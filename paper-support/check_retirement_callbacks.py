"""Join kernel wait intervals to sealed program inventories and independently consumed jobs."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sqlite3
import sys
import tarfile
from typing import NamedTuple

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
sys.path[:0] = [str(ART / 'protocol'), str(ART / 'experiments')]
import check_retirement_trace as protocol
from verify_final_service_cost import digest, distribution, inspect, need, read

VERSION = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
PLAN = '27453a737defeff78c1aa7263eaf04751e05db319daa02bdf99365620b2f9320'
PILOT = '34e249314bfe8b057bad335f995961193eb813a678073dcc2114a3cfca7e43e1'
SENSOR = '2e82753e3e4aecd53e5134c4d913624141d49b255a653ce230a99069c8af68cc'
DRIVER = 'cb22aeae659cf2c37d13b55af86af34aff37dec3cdb765591864ad8d121f7b07'
UNLINK = 'bpf_trampoline_unlink_prog'
WAITS = ('synchronize_rcu_tasks', 'synchronize_rcu_tasks_rude', 'synchronize_rcu_tasks_trace', 'synchronize_rcu')


class Event(NamedTuple):
    time: int
    name: str
    tid: int
    program_name: str


def read_window(directory):
    observer = read(directory / 'observer.json')
    need(observer['exit_code'] == 0 and not (directory / 'tracer-stderr.txt').read_bytes(),
         'observer exited with an error or reported missed events')
    clocks = {}
    programs = defaultdict(list)
    for line in (directory / 'kernel-events.txt').read_text().splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if fields[0] == 'clock':
            _, ns, when = fields
            need(when not in clocks, 'repeated observer clock')
            clocks[when] = int(ns)
        else:
            kind, ns, name, ident, thread, progname = fields
            need(kind == 'event' and int(ident) > 0 and int(thread) > 0, 'invalid kernel event')
            programs[int(ident)].append(Event(int(ns), name, int(thread), progname))
    need(set(clocks) == {'begin', 'end'} and observer['launch_ns'] <= clocks['begin'] <= observer['ready_ns']
         < observer['stop_request_ns'] <= clocks['end'] <= observer['reaped_ns'], 'observer clock or lifetime differs')
    need(all(clocks['begin'] <= e.time <= clocks['end'] for events in programs.values() for e in events),
         'kernel event outside observation')
    return observer, programs


def union_ns(intervals, left, right):
    """Wall time covered at least once, clipped to the production retirement interval."""
    elapsed = 0
    cursor = left
    for start, end in sorted(intervals):
        covered = max(0, min(end, right) - max(cursor, start))
        elapsed += covered
        cursor = max(cursor, end)
    return elapsed


def decode_program(events, prog):
    marks = {}
    spans = defaultdict(list)
    opened = defaultdict(list)
    for event in sorted(events):
        if event.name in ('link_free', 'link_done', 'unload'):
            need(event.name not in marks and event.program_name == ('-' if event.name == 'link_done' else prog['name']),
                 'duplicate event or kernel program name differs')
            marks[event.name] = event
        else:
            side, fn = event.name.split(':')
            need(fn in (*WAITS, UNLINK) and event.program_name == '-', 'unknown nested function')
            key = (event.tid, fn)
            if side == 'kprobe':
                opened[key].append(event.time)
            else:
                need(side == 'kretprobe' and opened[key], 'unmatched function return')
                spans[fn].append((opened[key].pop(), event.time))
    need(set(marks) == {'link_free', 'link_done', 'unload'} and not any(opened.values()),
         'incomplete link, unload, or nested wait observation')
    start, end, unload = (marks[n] for n in ('link_free', 'link_done', 'unload'))
    need(start.tid == end.tid and prog['load_time'] < start.time <= end.time and start.time <= unload.time,
         'link ownership, program load time or notification order differs')
    need(all(e.tid == start.tid and start.time <= e.time <= end.time for e in events if ':' in e.name),
         'nested call on another thread or outside its matching link release')
    return (start.time, end.time), unload.time, spans


def kernel_observations(programs, events, phases, profile, commit):
    spans = defaultdict(list)
    links = []
    notifications = {}
    lsm_unlinks = 0
    nested_tasks = 0
    for prog in programs:
        link, unload, functions = decode_program(events.pop(prog['id'], []), prog)
        links.append(link)
        notifications[prog['name']] = unload
        for fn, intervals in functions.items():
            spans[fn].extend(intervals)
        if prog['type'] == 29:  # BPF_PROG_TYPE_LSM
            for left, right in functions[UNLINK]:
                lsm_unlinks += 1
                nested_tasks += any(left <= a <= b <= right for a,b in functions['synchronize_rcu_tasks'])
    left, right = phases['RETIRING'], phases['RETIRED']
    last = max(notifications, key=notifications.get)
    wait_intervals = [pair for fn in WAITS for pair in spans[fn]]
    tasks = spans['synchronize_rcu_tasks']
    occupancy = union_ns(wait_intervals, left, right)
    need(len(notifications) == len(programs) and left <= max(notifications.values()) and right > left,
         'inventory names or retirement timestamps differ')
    return {'programs': len(programs), 'lsm_unlinks': lsm_unlinks, 'lsm_unlinks_with_tasks_wait': nested_tasks,
            'wait_calls': {fn: len(spans[fn]) for fn in WAITS},
            'wait_union_ns': occupancy, 'wait_share_percent': 100 * occupancy / (right - left),
            'union_by_function_ns': {fn: union_ns(spans[fn], left, right) for fn in WAITS},
            'tasks_waits_overlap': sum(b-a for a,b in tasks) != union_ns(tasks, min(a for a,b in links), max(b for a,b in links)),
            'links_overlap': sum(b-a for a,b in links) > union_ns(links, min(a for a,b in links), max(b for a,b in links)),
            'last_unload_name': last, 'last_unload_ns': notifications[last],
            'last_unload_to_absent_ns': profile['absent_probe_ns'] - notifications[last],
            'commit_before_last_unload': commit < notifications[last]}


def check_inputs_and_recipient(folder, summary, fixture, outcome):
    with tarfile.open(folder / 'audit.tar.gz') as archive:
        def member(path):
            data = archive.extractfile(path).read()
            need(protocol.sha(data) == summary['audit']['members'][path], 'archived member digest differs')
            return data

        contract = json.loads(member('task/public/task-contract.json'))['contract']
        approval = json.loads(member('task/approval.json'))
        grant = json.loads(member('task/public/grant.json'))['grant']
        derivation = json.loads(member('task/public/derivation.json'))
        budget = json.loads(member('task/public/authorization-budget.json'))
        inventory = json.loads(member('task/public/programs.json'))
        stage = contract['stages']['main']
        permit = summary['permit']['body']
        attested = permit['terminal']['contract']
        binding = summary['binding']
        need(stage['policy'] == fixture['policy'] and stage['application'] == fixture['application']
             and stage['retirement_before_issue'] == 'fenced-handoff' and approval['engine'] == 'native'
             and attested['contract_sha256'] == derivation['body']['contract_sha256'] == approval['contract_sha256']
             == protocol.sha(protocol.canonical(contract))
             and attested['derivation_sha256'] == protocol.sha(protocol.canonical(derivation))
             and attested['grant_sha256'] == binding['grant_sha256'] == protocol.sha(protocol.canonical(grant))
             and permit['terminal']['approval_sha256'] == protocol.sha(protocol.canonical(approval))
             and grant['recipients'] == [binding['recipient']] and grant['task_id'] == binding['task_id']
             and grant['expires_unix'] == contract['expires_unix'] == permit['expires_unix'] == budget['contract_expires_unix']
             and approval['execution_timeout_ms'] == budget['execution_timeout_ms'] == 60000
             and budget['grant_lifetime_seconds'] == approval['grant_lifetime_seconds'] == 180
             and inventory == summary['inventory'], 'workload, budget, or inventory differs')
        for name, content in fixture['inputs'].items():
            data = member('task/inputs/' + name)
            need(data == content.encode() and protocol.sha(data) == approval['input_sha256'][name]
                 == contract['inputs'][stage['input_refs'][name]['input']]['sha256'], 'approved input changed')
    receipt = outcome['business']['result']
    if fixture['application'] == 'configuration':
        need(json.loads(bytes.fromhex(receipt['actual_health_hex'])) == receipt['actual_health']
             and receipt['status'] == 'DEPLOYED_AND_READ', 'missing independent TLS deployment')
    else:
        dbfile = folder / 'business.sqlite'
        with sqlite3.connect(dbfile.resolve().as_uri() + '?mode=ro&immutable=1', uri=True) as db:
            dbrows = db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status '
                                'FROM balances WHERE generation=? ORDER BY account,invoice', (outcome['generation'],)).fetchall()
            ingested = db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall()
        need([list(r) for r in dbrows] == receipt['business_rows'] and receipt['retry'] == 'ALREADY_APPLIED'
             and ingested == [(outcome['generation'], receipt['object_sha256'])], 'independent ledger differs')


def summarize(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[(row['instance'], row['configuration'])].append(row)
    result = {}
    for (instance, mode), cohort in groups.items():
        arms = {arm: {r['block']: r for r in cohort if r['observer'] == arm} for arm in ('on', 'off')}
        on, off = arms['on'], arms['off']
        need(on.keys() == off.keys() and len(cohort) == 2 * len(on), 'missing within-block comparison')
        kernels = [r['kernel'] for r in on.values()]
        quantities = ('wait_union_ns', 'wait_share_percent', 'last_unload_to_absent_ns')
        result[instance + '/' + mode] = {
            'pairs': len(on), 'observer_on_first': sum(on[b]['index'] < off[b]['index'] for b in on),
            'retirement_ns': {arm: distribution([r['retirement_ns'] for r in a.values()]) for arm,a in arms.items()},
            'on_minus_off_ns': {m: distribution([on[b][m] - off[b][m] for b in on]) for m in ('retirement_ns', 'service_return_ns')},
            'kernel': {m: distribution([r[m] for r in kernels]) for m in quantities},
            'per_flavor_union_ns': {fn: distribution([r['union_by_function_ns'][fn] for r in kernels]) for fn in WAITS},
            'last_unload_names': dict(Counter(r['last_unload_name'] for r in kernels)),
            'tasks_waits_overlap': sum(r['tasks_waits_overlap'] for r in kernels),
            'links_overlap': sum(r['links_overlap'] for r in kernels),
            'commit_before_last_unload': sum(r['commit_before_last_unload'] for r in kernels),
            'lsm_unlinks': sum(r['lsm_unlinks'] for r in kernels),
            'lsm_unlinks_with_tasks_wait': sum(r['lsm_unlinks_with_tasks_wait'] for r in kernels)}
    return result


def verify(root, pilot):
    manifest = ART / 'records/final-custody-20261122/freeze.json'
    need(digest(manifest) == VERSION, 'wrong frozen subject')
    frozen = read(manifest)['files']
    reg, plan = read(root / 'registration.json'), read(root / 'plan.json')
    need(reg['freeze_sha256'] == VERSION and plan['pilot'] == pilot
         and reg['plan_sha256'] == digest(root / 'plan.json') == (PILOT if pilot else PLAN), 'enrollment changed')
    for filename, wanted, field in [('retirement_callbacks.bt', SENSOR, 'sensor_sha256'),
                                    ('run_retirement_callbacks.py', DRIVER, 'driver_sha256')]:
        need(digest(root / filename) == reg[field] == digest(SUPPORT / filename) == wanted, 'instrumentation changed')
    raw = read(root / 'evidence-hashes.json')
    need(set(raw) == {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p != root / 'evidence-hashes.json'}
         and all(digest(root / path) == d for path,d in raw.items()), 'raw archive incomplete or changed')
    ref = 'records/final-service-cost-plan.json'
    fixture_path = read(ART / ref)['fixture']
    sources = [ref, fixture_path, 'build/ff-run', 'build/flowfence.bpf.o', 'src/runner.c', 'services/execution.py',
               'experiments/final_service_cost.py', 'experiments/verify_final_service_cost.py',
               'experiments/verify_application_round.py', 'protocol/check_retirement_trace.py']
    need(all(digest(ART / name) == frozen[name] for name in sources) and plan['reference_plan_sha256'] == frozen[ref]
         and plan['fixture_sha256'] == frozen[fixture_path], 'frozen cost subject, inputs, or oracle changed')
    fixtures = read(ART / fixture_path)['instances']
    deck = plan['schedule']
    windows = {b: read_window(root / 'observers' / f'{b:03}') for b in {i['block'] for i in deck}}
    need(len(deck) == (2 if pilot else 240), 'incomplete schedule')
    seen = set()
    used_ids = set()
    rows = []
    for index, item in enumerate(deck, 1):
        folder = root / f'{index:04}'
        state, metrics, _ = inspect(folder, item, fixtures[item['instance']], seen, VERSION)
        need(state == 'completed', f'failed task {index}')
        trace = protocol.cohort_case(folder)
        outcome = read(folder / 'outcome.json')
        summary = read(folder / 'terminal-summary.json')['body']
        check_inputs_and_recipient(folder, summary, fixtures[item['instance']], outcome)
        observed, events = windows[item['block']]
        ids = {p['id'] for p in summary['inventory']['programs']}
        need(trace['scope']['boot_id'] == reg['boot_id'] and not used_ids.intersection(ids)
             and len(ids) == 14 and (not rows or rows[-1]['retired_ns'] <= trace['bound_ns']),
             'boot, program ownership, or successive UID binding differs')
        used_ids.update(ids)
        row = dict(item, index=index, generation=trace['generation'], bound_ns=trace['bound_ns'], retired_ns=trace['retired_ns'],
                   retirement_ns=metrics['retirement_ns'], service_return_ns=metrics['service_return_ns'])
        if item['observer'] == 'on':
            need(observed['ready_ns'] <= outcome['begin_ns'] <= outcome['gc_end_ns'] <= observed['stop_request_ns'],
                 'observer did not span the complete measured job')
            phases = {p['phase']: p['time_ns'] for p in read(folder / 'lifecycle.json')}
            decision, _ = protocol.committed(summary, summary['permit'])
            row['kernel'] = kernel_observations(summary['inventory']['programs'], events, phases,
                                                read(folder / 'retirement-profile.json'), decision)
        else:
            need(all(outcome['gc_end_ns'] <= w['launch_ns'] or w['reaped_ns'] <= outcome['begin_ns']
                     for w,_ in windows.values()), 'control overlaps a live observer')
        rows.append(row)
    need(all(not events for _, events in windows.values()), 'unassigned kernel events in enrolled observation windows')
    cells = summarize(rows)
    if not pilot:
        need(len(cells) == 4 and all(c['pairs'] == 30 and c['observer_on_first'] == 15 for c in cells.values()),
             'formal pairing or order balance differs')
    return {'status': 'verified', 'freeze_sha256': VERSION, 'pilot': pilot, 'plan_sha256': reg['plan_sha256'],
            'driver_sha256': DRIVER, 'sensor_sha256': SENSOR, 'verifier_sha256': digest(Path(__file__)),
            'registration_sha256': digest(root / 'registration.json'), 'inventory_sha256': digest(root / 'evidence-hashes.json'),
            'kernel_signature': reg['kernel_signature'], 'boot_id': reg['boot_id'], 'kernel_btf_sha256': reg['kernel_btf_sha256'],
            'frozen_inputs': {p: frozen[p] for p in sources}, 'rows': rows, 'cells': cells,
            'scope': 'Synchronous wait spans measured on the kernel thread releasing the identified program link. '
                     'Taking the union removes overlapping elapsed intervals. Wait duration includes scheduling. '
                     'Unloading is the kernel perf notification; the existing exact absence checks decide retirement.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--pilot', action='store_true', help='check the final instrumentation pilot separately')
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.root.resolve()):
        parser.error('write the report outside the raw cohort')
    result = verify(args.root.resolve(), args.pilot)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(f"Verified {len(result['rows'])} independent workload outcomes in {len(result['cells'])} paired cells.")
