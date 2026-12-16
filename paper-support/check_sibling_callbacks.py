"""Compare completed unlink intervals at the same hook under an approved parallel ledger contract."""
import argparse
from collections import Counter
import json
from pathlib import Path

import check_retirement_callbacks as trace
from verify_structural_round import verify as verify_business

TEMPLATE = 'records/r8-structural-heldout-20261114/plan-final-r3.json'
DRIVER = '03e7bedf5300ac3255ce3b9e127d1c0afd0fb6f1d447997d7949c6e4c6c20293'
PLAN = '73c999b3dd90e45dbe0dc34d2e7c0176d0027f13acdac2a515c73e09188231cc'
PILOT = '079860a28bb51df100319a5ab92dfffb5ebc400b56513431787693ee5d73335c'


def json_lines(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def stage_observation(path, contract, fact, events, boot_id):
    phase = path / 'evidence/public'
    inventory = trace.read(phase / 'programs.json')
    scope = inventory['scope']
    times = trace.protocol.disposition(json_lines(phase / 'lifecycle.jsonl'), json_lines(phase / 'retirement.jsonl'), inventory)
    binding = trace.read(phase / 'binding.json')
    approval = trace.read(path / 'evidence/approval.json')
    outcome = trace.read(path / 'outcome.json')
    result = outcome['result']
    trace.need(scope['boot_id'] == boot_id and result['retirement'] == 'sync' and result['binding'] == binding
               and fact['generation'] == binding['generation'] == outcome['generation']
               and fact['retired_ns'] == times['RETIRED'] and trace.read(phase / 'task-contract.json') == contract
               and approval['engine'] == 'native' and approval['stage'] == path.name and approval['uid'] == inventory['uid']
               and approval['contract_sha256'] == result['contract_sha256'] == trace.protocol.sha(trace.protocol.canonical(contract['contract']))
               and contract['contract']['stages'][path.name]['retirement_before_issue'] == 'fenced-handoff',
               'execution identity, disposition, or signed policy differs')
    hooks = {}
    ids = set()
    for p in inventory['programs']:
        ids.add(p['id'])
        _, _, functions = trace.decode_program(events.pop(p['id'], []), p)
        if p['type'] != 29:
            continue
        unlink, = functions[trace.UNLINK]
        waits = functions['synchronize_rcu_tasks']
        trace.need(p['name'] not in hooks and all(unlink[0] <= start <= end <= unlink[1] for start,end in waits),
                   'task wait is outside the observed LSM trampoline unlink')
        hooks[p['name']] = {'id': p['id'], 'tag': p['tag'], 'unlink': unlink, 'tasks_wait_ns': sum(b-a for a,b in waits),
                            'tasks_wait_calls': len(waits)}
    trace.need(len(ids) == 14 and len(hooks) == 11, 'per-stage inventory differs')
    return {'stage': path.name, 'uid': inventory['uid'], 'cgroup': inventory['cgroup'], 'generation': binding['generation'],
            'boot_id': boot_id, 'bound_ns': times['BOUND'], 'retired_ns': times['RETIRED'],
            'retirement_ns': times['RETIRED'] - times['RETIRING'], 'ids': sorted(ids), 'hooks': hooks}


def wave_observation(first, second):
    trace.need(first['uid'] != second['uid'] and first['cgroup'] != second['cgroup']
               and first['generation'] != second['generation'] and not set(first['ids']).intersection(second['ids'])
               and first['hooks'].keys() == second['hooks'].keys(), 'concurrent stages do not have disjoint identities')
    joint_bound = max(first['bound_ns'], second['bound_ns'])
    observations = []
    leaders = []
    for name, a in first['hooks'].items():
        b = second['hooks'][name]
        trace.need(a['tag'] == b['tag'] and joint_bound <= min(a['unlink'][0], b['unlink'][0]),
                   'peer attachment was not established before release of this hook')
        earlier, later, order = a, b, (first, second)
        if b['unlink'][0] < a['unlink'][0]:
            earlier, later, order = b, a, (second, first)
        record = {'name': name, 'tag': a['tag']}
        if earlier['unlink'][1] < later['unlink'][0]:
            record.update(order='strict', earlier_id=earlier['id'], later_id=later['id'],
                          earlier_waits=earlier['tasks_wait_calls'], later_waits=later['tasks_wait_calls'])
            leaders.append(order[0]['stage'])
        else:
            record.update(order='overlap', stage_ids=[a['id'], b['id']], waits=[a['tasks_wait_calls'], b['tasks_wait_calls']])
        observations.append(record)
    same = len(leaders) == len(observations) and len(set(leaders)) == 1
    durations = None
    if same:
        ordered = (first, second) if leaders[0] == first['stage'] else (second, first)
        durations = [stage['retirement_ns'] for stage in ordered]
    return {'stages': [first, second], 'hook_pairs': observations, 'same_stage_first_all_hooks': same,
            'retirement_ns_in_hook_order': durations}


def verify(root, pilot):
    manifest = trace.ART / 'records/final-custody-20261122/freeze.json'
    reg, plan = trace.read(root / 'registration.json'), trace.read(root / 'plan.json')
    frozen = trace.read(manifest)['files']
    source = trace.ART / TEMPLATE
    original = trace.read(source)
    condition, = (s for s in original['schedule'] if s['case'] == 'ledger-independent-branches-full-native')
    workflow, = (s for s in original['workflows'] if s['id'] == condition['workflow'])
    jobs = 2 if pilot else 30
    trace.need(trace.digest(manifest) == reg['freeze_sha256'] == trace.VERSION
               and reg['plan_sha256'] == trace.digest(root / 'plan.json') == (PILOT if pilot else PLAN) and plan['pilot'] == pilot
               and plan['original_plan_sha256'] == trace.digest(source) == frozen[TEMPLATE]
               and plan['original_case'] == condition['case'] and plan['workflows'] == [workflow]
               and plan['schedule'] == [condition | {'case': f'pair-{i:02}'} for i in range(1, jobs+1)],
               'source, enrollment or cohort differs')
    code = {'run_sibling_callbacks.py': DRIVER, 'retirement_callbacks.bt': trace.SENSOR, 'run_retirement_callbacks.py': trace.DRIVER}
    trace.need(code == reg['instruments_sha256'] and all(trace.digest(root / k) == trace.digest(trace.SUPPORT / k) == v
               for k,v in code.items()), 'driver or observer differs')
    sources = [TEMPLATE, 'experiments/structural_round.py', 'experiments/verify_structural_round.py',
               'experiments/contract_oracle.py', 'experiments/verify_application_round.py', 'protocol/check_retirement_trace.py',
               'build/flowfence.bpf.o', 'build/ff-run', 'services/execution.py']
    trace.need(all(trace.digest(trace.ART/name) == frozen[name] for name in sources), 'frozen production or checker differs')
    raw = trace.read(root / 'evidence-hashes.json')
    trace.need(set(raw) == {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p != root / 'evidence-hashes.json'},
               'raw archive input list differs')
    for name,item in plan['files'].items():
        p = root / 'raw-inputs' / Path(name).relative_to('inputs')
        trace.need(original['files'][name] == item and raw[str(p.relative_to(root))] == trace.digest(p) == item['sha256'],
                   'registered structural input differs')
    # The frozen business oracle reads all inventoried files, resolves both
    # stages' approved predecessor data, and reopens each recipient's SQLite DB.
    business = verify_business(root)
    facts = {(row['case'], row['stage']): row['fact'] for row in business['rows']}
    observer, events = trace.read_window(root / 'observer')
    outputs = []
    all_ids = set()
    for item in plan['schedule']:
        path = root / item['case']
        contract = trace.read(path / 'contract.json')
        outcome = trace.read(path / 'outcome.json')
        trace.need(observer['ready_ns'] <= outcome['begin_ns'] < outcome['end_ns'] <= observer['stop_request_ns']
                   and contract['contract']['layout']['waves'] == workflow['waves'], 'observer or workflow layout differs')
        for names in workflow['waves']:
            a,b = [stage_observation(path / name, contract, facts[item['case'], name], events, reg['boot_id']) for name in names]
            wave = wave_observation(a,b)
            ids = set(a['ids'] + b['ids'])
            trace.need(not ids.intersection(all_ids), 'program ID repeated between waves')
            all_ids.update(ids)
            outputs.append({'case': item['case'], 'wave': names, **wave})
    trace.need(business['workflows'] == jobs and business['stages'] == 4 * jobs and len(outputs) == 2 * jobs
               and len(business['parallel_waves']) == len(outputs) and not events, 'incomplete or unassigned observations')
    hooks = [r for w in outputs for r in w['hook_pairs']]
    strict = [r for r in hooks if r['order'] == 'strict']
    uniform = [w['retirement_ns_in_hook_order'] for w in outputs if w['same_stage_first_all_hooks']]
    return {'status': 'verified', 'freeze_sha256': trace.VERSION, 'pilot': pilot, 'plan_sha256': reg['plan_sha256'],
            'registration_sha256': trace.digest(root / 'registration.json'), 'inventory_sha256': trace.digest(root/'evidence-hashes.json'),
            'verifier_sha256': trace.digest(Path(__file__)), 'trace_reader_sha256': trace.digest(Path(trace.__file__)),
            'instruments_sha256': code, 'frozen_inputs': {name:frozen[name] for name in sources}, 'kernel_signature': reg['kernel_signature'],
            'workflows': jobs, 'stages': business['stages'], 'waves': outputs, 'hook_pairs': len(hooks), 'strict_pairs': len(strict),
            'overlap_pairs': len(hooks)-len(strict), 'wait_pattern_in_strict_pairs': dict(Counter(
                f"{r['earlier_waits']},{r['later_waits']}" for r in strict)),
            'uniform_waves': len(uniform), 'retirement_ns_in_uniform_waves': [
                trace.distribution([r[i] for r in uniform]) for i in (0,1)] if uniform else [],
            'scope': 'Order is determined by the kernel unlink intervals for the same named and tagged hook, '
                     'independently of total stage latency. Overlapping calls are retained without a direction. '
                     'The two waves within one contract are related. Coverage concerns these approved ledger workflows.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.root.resolve()):
        parser.error('choose an output outside the raw cohort')
    report = verify(args.root.resolve(), args.pilot)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(f"Verified {report['stages']} consumed stages and {report['hook_pairs']} matched hook pairs.")
