"""Rebuild each pair from signed approvals, kernel journals, receipts and posted ledgers."""
import argparse
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import tarfile

from check_validator_delivery import business_files
from check_signed_retirement import ART, FREEZE, digest, load, require

sys.path.insert(0, str(ART))
from protocol import check_retirement_trace as trace
from verify_final_service_cost import distribution

NAMES = ('reconciliation-h00', 'reconciliation-h01')


def task(folder, instance, mode, uid, expires):
    case = trace.cohort_case(folder)
    raw, api = load(folder/'outcome.json'), load(folder/'api.json')
    summary = load(folder/'terminal-summary.json')['body']
    permit = summary['permit']['body']
    binding = summary['binding']
    audit = summary['audit']
    require(audit['fully_read_back'] and digest(folder/'audit.tar.gz') == audit['sha256'],
            'terminal archive identity differs')
    with tarfile.open(folder/'audit.tar.gz') as archive:
        def read(name):
            data = archive.extractfile(name).read()
            require(trace.sha(data) == audit['members'][name], 'archived member changed: ' + name)
            return data

        approval = json.loads(read('task/approval.json'))
        contract = json.loads(read('task/public/task-contract.json'))['contract']
        budget = json.loads(read('task/public/authorization-budget.json'))
        command = json.loads(read('task/public/command.json'))
        grant = json.loads(read('task/public/grant.json'))['grant']
        derived = json.loads(read('task/public/derivation.json'))
        inventory = summary['inventory']
        require(json.loads(read(f"runtime/flowfence-{inventory['pid']}.programs.json")) == inventory
                and json.loads(read('task/public/programs.json')) == inventory,
                'kernel inventory and archived generation handoff differ')
        stage = contract['stages']['main']
        for name, original in instance['inputs'].items():
            data = read('task/inputs/' + name)
            require(data == original.encode() and approval['input_sha256'][name] ==
                    contract['inputs'][stage['input_refs'][name]['input']]['sha256'] == trace.sha(data),
                    'approved ledger input differs')
        health = json.loads(read('task/health-receipts.json')) if 'task/health-receipts.json' in audit['members'] else []
    terminal = permit['terminal']
    fact = terminal['contract']
    require(stage['application'] == approval['application'] == 'reconciliation' and stage['policy'] == instance['policy']
            and stage['retirement_before_issue'] == 'fenced-handoff' and approval['engine'] == 'native'
            and api['task_complete'] and not api['cache']['cold'] and api['outcome'] == 'COMMITTED'
            and derived['body']['generation'] == binding['generation'] == case['generation']
            and trace.sha(trace.canonical(contract)) == approval['contract_sha256'] == fact['contract_sha256']
            and trace.sha(trace.canonical(derived)) == fact['derivation_sha256']
            and trace.sha(trace.canonical(grant)) == fact['grant_sha256'] == binding['grant_sha256']
            and case['uid'] == approval['uid'] == uid and grant['recipients'] == [binding['recipient']]
            and command[command.index('--mode') + 1] == '0'
            and command[command.index('--retirement') + 1] == api['retirement'] == mode,
            'native protection, authorization or scheduling differs')
    require(terminal['custody']['holder'] == ('launcher' if mode == 'sync' else 'reclaimer')
            and budget['execution_timeout_ms'] == approval['execution_timeout_ms'] == 60000
            and budget['grant_lifetime_seconds'] == approval['grant_lifetime_seconds'] == 180
            and contract['expires_unix'] == grant['expires_unix'] == permit['expires_unix'] == expires
            and budget['expires_unix'] == budget['contract_expires_unix'] == expires,
            'disposition or original authorization deadline differs')
    programs = {p['id'] for p in summary['inventory']['programs']}
    absence = summary['absence']
    require(absence['status'] == 'absent' and len(absence['checks']) == len(programs)
            and {(p['id'], p['errno']) for p in absence['checks']} == {(n, 2) for n in programs},
            'missing exact observation at collection')
    data = (folder/'consumer.tar').read_bytes()
    business = raw['business']
    business_files(folder, instance, data, {'generation': binding['generation'], 'health': health}, business['result'])
    journal = {e['phase']: e['time_ns'] for e in load(folder/'lifecycle.json')}
    inventory_time = summary['inventory']['recorded_ns']
    loads = sorted((dict(name=p['name'], id=p['id'], load_time_ns=p['load_time']) for p in summary['inventory']['programs']),
                   key=lambda p: p['load_time_ns'])
    require(journal['CREATED'] <= inventory_time <= case['bound_ns'] and len(loads)>1
            and all(0<x['load_time_ns']<y['load_time_ns'] for x,y in zip(loads,loads[1:])),
            'program load sequence or inventory timestamp differs')
    downloaded = raw['download']
    require(raw['submitted_ns'] <= journal['CREATED'] <= case['bound_ns'] <= journal['RUNNING']
            <= journal['RETIRING'] <= raw['returned_ns'] <= downloaded['begin_ns']
            <= downloaded['result']['begin_ns'] <= downloaded['result']['end_ns']
            <= downloaded['end_ns'] <= business['begin_ns'] <= business['end_ns']
            and terminal['issued_ns'] <= raw['returned_ns'], 'posting, execution and API clocks disagree')
    if mode == 'sync':
        require(case['retired_ns'] <= terminal['issued_ns'], 'synchronous release preceded exact retirement')
    return dict(generation=case['generation'], uid=uid, scope=case['scope'], programs=sorted(programs),
                submitted_ns=raw['submitted_ns'], created_ns=journal['CREATED'], inventory_ns=inventory_time,
                program_loads=loads, bound_ns=case['bound_ns'],
                running_ns=journal['RUNNING'], retiring_ns=journal['RETIRING'], retired_ns=case['retired_ns'],
                permit_ns=terminal['issued_ns'], returned_ns=raw['returned_ns'], posted_ns=business['end_ns'],
                cache_prepare_ns=api['cache']['prepare_ns'], issued_unix_ns=budget['issued_unix_ns'],
                bytes=len(data), object_sha256=trace.sha(data))


def pair(folder, card, fixtures):
    require(load(folder/'enrolled.json') == card, 'pair enrollment differs')
    offer = load(folder/'offer.json')
    dispatch = load(folder/'dispatch.json')
    origin = offer['monotonic_ns']
    expires = offer['expires_unix']
    require(expires == offer['wall_ns']//10**9 + 180, 'pair deadline was not fixed at first offer')
    a = task(folder/'1', fixtures[NAMES[0]], card['mode'], 61111, expires)
    b = task(folder/'2', fixtures[NAMES[1]], card['mode'], 61110 + card['slots'], expires)
    check, ready = dispatch['availability_begin_ns'], dispatch['availability_end_ns']
    require(origin <= a['submitted_ns'] and a['posted_ns'] == dispatch['second_offer_ns']
            and a['posted_ns'] <= check <= ready <= b['submitted_ns'] and a['scope'] == b['scope']
            and a['generation'] != b['generation'] and a['object_sha256'] != b['object_sha256']
            and offer['wall_ns'] <= a['issued_unix_ns'] <= b['issued_unix_ns'] < expires*10**9,
            'successive requests, original deadline or fixtures differ')
    if a['uid'] == b['uid']:
        require(a['retired_ns'] <= ready, 'second use started before exact retirement')
    elif b['bound_ns'] < a['retired_ns']:
        require(not set(a['programs']).intersection(b['programs']), 'overlapping live execution identity')
    # The four B intervals form an exact partition. CREATED and BOUND are observed
    # kernel lifecycle boundaries; their difference includes setup and scheduling.
    times = dict(first_post=a['posted_ns']-origin, second_queue=b['submitted_ns']-a['posted_ns'],
                 second_before_created=b['created_ns']-b['submitted_ns'], second_create_to_bound=b['bound_ns']-b['created_ns'],
                 second_bound_to_post=b['posted_ns']-b['bound_ns'], second_post=b['posted_ns']-a['posted_ns'],
                 pair_post=b['posted_ns']-origin, availability_check=ready-check,
                 first_retirement_remaining=max(0, a['retired_ns']-a['posted_ns']))
    require(times['second_post'] == sum(times[n] for n in ('second_queue','second_before_created',
            'second_create_to_bound','second_bound_to_post')) and times['pair_post'] == times['first_post']+times['second_post'],
            'latency partition differs')
    # Localize the pilot's long CREATED-to-BOUND intervals. The two kernel
    # load-time statistics take differences within that clock only.
    loads = b['program_loads']
    times.update(second_create_to_inventory=b['inventory_ns']-b['created_ns'],
                 second_inventory_to_bound=b['bound_ns']-b['inventory_ns'],
                 second_load_stamp_span=loads[-1]['load_time_ns']-loads[0]['load_time_ns'],
                 second_largest_load_gap=max(y['load_time_ns']-x['load_time_ns'] for x,y in zip(loads,loads[1:])))
    return dict(**card, origin_ns=origin, expires_unix=expires, availability_begin_ns=check, availability_end_ns=ready,
                first=a, second=b, times_ns=times)


def distributions(rows):
    groups = defaultdict(list)
    for r in rows:
        for metric, ns in r['times_ns'].items():
            groups[r['slots'], r['mode'], metric].append(ns / 1e9)
    cells = [dict(slots=slots, mode=mode, metric=metric, **distribution(values))
             for (slots, mode, metric), values in sorted(groups.items())]
    blocks = defaultdict(dict)
    for r in rows:
        blocks[r['block']][r['slots'],r['mode']] = r['times_ns']
    deltas = defaultdict(list)
    for block in blocks.values():
        for metric in rows[0]['times_ns']:
            for capacity in (1, 2):
                delta = block[capacity,'sync'][metric] - block[capacity,'async'][metric]
                deltas[f'sync minus async, {capacity} slots', metric].append(delta / 1e9)
            for mode in ('sync','async'):
                delta = block[1,mode][metric] - block[2,mode][metric]
                deltas[f'one minus two slots, {mode}', metric].append(delta / 1e9)
    return cells, [dict(comparison=label, metric=metric, **distribution(values))
                   for (label,metric), values in sorted(deltas.items())]


def verify(root):
    freeze = ART/'records/final-custody-20261122/freeze.json'
    require(digest(freeze) == FREEZE, 'production archive differs')
    subject = load(freeze)['files']
    fixture = ART/'records/r6-heldout-instances-20261111.json'
    for name in ('services/execution.py', 'scripts/task_execution.py', 'src/runner.c', 'services/task_contract.py',
                 'protocol/check_retirement_trace.py', 'experiments/verify_application_round.py',
                 'services/application_consumer.py', str(fixture.relative_to(ART))):
        require(digest(ART/name) == subject[name], 'frozen source differs: ' + name)
    plan, reg = load(root/'plan.json'), load(root/'registration.json')
    require(plan['freeze_sha256'] == FREEZE and plan['fixture_sha256'] == digest(fixture)
            and plan['instances'] == list(NAMES) and (plan['execution_seconds'],plan['authorization_seconds'])==(60,180)
            and reg['plan_sha256'] == digest(root/'plan.json') and reg['driver_sha256'] == digest(root/'driver.py'),
            'unregistered plan or workload')
    if not plan['pilot']:
        require(reg['driver_sha256'] == digest(Path(__file__).with_name('run_successive_delivery.py')), 'formal driver differs')
    inventory = load(root/'evidence-hashes.json')
    require(inventory == {str(p.relative_to(root)):digest(p) for p in root.rglob('*')
            if p.is_file() and p != root/'evidence-hashes.json'}, 'raw evidence inventory differs')
    blocks = 1 if plan['pilot'] else 30
    deck = plan['schedule']
    require(Counter((r['block'],r['slots'],r['mode']) for r in deck) ==
            Counter(product(range(1,blocks+1), (1,2), ('sync','async'))), 'incomplete enrollment')
    first = Counter()
    for left,right in zip(deck[::2],deck[1::2],strict=True):
        require(left['block']==right['block'] and left['slots']==right['slots'] and left['mode']!=right['mode'],
                'mode pair is not adjacent')
        first[left['slots'],left['mode']] += 1
    if not plan['pilot']:
        require(set(first.values())=={15} and len(first)==4, 'mode order not balanced')
    fixtures = load(fixture)['instances']
    rows = [pair(root/f'{i:04}', card, fixtures) for i,card in enumerate(deck,1)]
    generations = set()
    retired = {}
    for r in rows:
        require(reg['start_ns'] <= r['origin_ns'], 'job predates registration')
        for t in (r['first'], r['second']):
            require(t['generation'] not in generations and retired.get(t['uid'],0) <= t['bound_ns'],
                    'duplicate generation or overlapping use of the same UID')
            generations.add(t['generation'])
            retired[t['uid']] = t['retired_ns']
    cells, comparisons = distributions(rows)
    return dict(status='verified', freeze_sha256=FREEZE, pilot=plan['pilot'], kernel=reg['kernel'],
                verifier_sha256=digest(Path(__file__)), registration_sha256=digest(root/'registration.json'),
                raw_inventory_sha256=digest(root/'evidence-hashes.json'), rows=rows,
                distributions_seconds=cells, paired_differences_seconds=comparisons,
                scope='Two native ledger requests with a common original deadline. B arrives when A posts. '
                'Kernel identity and consumer postings are checked per generation. Distributions describe paired '
                'warm trials on the recorded VM. The post-pilot diagnostic includes every recorded program load '
                'timestamp; a gap between two timestamps does not identify a contended kernel lock.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(len(result['rows']), 'successive pairs verified against both kernel identities and consumer databases')
