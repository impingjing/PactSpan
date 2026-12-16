#!/usr/bin/env python3
"""Reconstruct paired validation schedules from archived observations of ordinary work."""
import argparse
import csv
import hashlib
import io
import itertools
import json
from pathlib import Path
import random
import sys
import tarfile

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
sys.path.insert(0, str(ART / 'experiments'))
from verify_final_service_cost import digest, distribution, inspect, need, read

FREEZE = ART / 'records/final-custody-20261122/freeze.json'
FROZEN_SHA256 = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
ARMS = ('serial', 'parallel')
METRICS = ('service_return_ns', 'read_completion_ns', 'business_completion_ns', 'validation_ns',
           'validation_before_wait_ns', 'overlap_with_native_cleanup_ns', 'validation_after_gate_ns',
           'wait_from_start_ns', 'handoff_from_start_ns', 'gate_minus_validated_ns', 'permit_after_join_ns')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archived_evidence(path):
    required = {'approval.json', 'validation-fact.json', 'public/authorization-budget.json', 'public/task-contract.json',
                'public/grant.json', 'public/retirement-custody.json', 'public/launch-identity.json',
                'public/wait4.json', 'public/wait-observation.json', 'public/permit.json'}
    rows = {}
    choices = {}
    with tarfile.open(path, 'r|gz') as archive:
        for member in archive:
            name = member.name.removeprefix('task/')
            if name in required:
                need(member.isfile() and name not in rows, 'duplicate or non-file audit record')
                rows[name] = json.load(archive.extractfile(member))
            elif name.startswith('public/feedback/decision-') and name.endswith('.json'):
                step = int(name.removesuffix('.json').rsplit('-', 1)[1])
                need(member.isfile() and step not in choices, 'invalid archived native decision')
                choices[step] = json.load(archive.extractfile(member))['action']
    need(required == rows.keys(), 'audit missing the approval, wait, custody, content fact or permit')
    need(sorted(choices) == list(range(len(choices))) and choices, 'missing fixed-action worker choice')
    return rows, tuple(choices[i] for i in range(len(choices)))


def overlap(begin, end, other_begin, other_end):
    return max(0, min(end, other_end) - max(begin, other_begin))


def check_subject(folder, item, instance, seen):
    status, metrics, retired = inspect(folder, item, instance, seen, FROZEN_SHA256)
    record = read(folder/'outcome.json')
    trial = {**item, 'status': status, 'generation': record.get('generation', ''),
             'consumer_bytes': 0 if status == 'completed' else None}
    if status != 'completed':
        return trial | {'failure': record.get('message', record.get('type', status))}

    api = read(folder/'api.json')
    ledger = read(folder/'lifecycle.json')
    phase = {row['phase']: row for row in ledger}
    events = {row['event']: row for row in api['timeline']}
    timelines = {key: row['time_ns'] for key, row in events.items()}
    evidence, actions = archived_evidence(folder/'audit.tar.gz')
    approval = evidence['approval.json']
    fact = evidence['validation-fact.json']['fact']
    budget = evidence['public/authorization-budget.json']
    contract = evidence['public/task-contract.json']['contract']
    grant = evidence['public/grant.json']['grant']
    permit = evidence['public/permit.json']['body']
    terminal = permit['terminal']
    identity = evidence['public/launch-identity.json']
    custody = evidence['public/retirement-custody.json']
    wait = evidence['public/wait-observation.json']
    wait4 = evidence['public/wait4.json']
    inputs = {key: sha(text.encode()) for key, text in instance['inputs'].items()}

    need(approval['input_sha256'] == fact['input_sha256'] == inputs and approval['policy'] == instance['policy'] and
         approval['application'] == instance['application'] and approval['engine'] == 'native', 'approved task changed')
    need(approval['execution_timeout_ms'] == budget['execution_timeout_ms'] == 60000 and
         approval['grant_lifetime_seconds'] == budget['grant_lifetime_seconds'] == 180, 'execution or grant budget differs')
    need(budget['contract_expires_unix'] == contract['expires_unix'] and
         budget['expires_unix'] == grant['expires_unix'] == permit['expires_unix'] ==
         min(contract['expires_unix'], budget['issued_unix_ns']//10**9 + 180),
         'original authority deadline changed')
    need(api['retirement'] == 'async' and api['finalization'] == item['finalization'] and api['reuse_validation'] is True,
         'execution settings differ from registration')
    need(terminal['contract']['object_sha256'] == fact['object_sha256'] == api['object_sha256'] and
         api['binding'] == permit['binding'] and terminal['contract']['generation'] == api['binding']['generation'] and
         approval['contract_sha256'] == api['contract_sha256'] == fact['contract_sha256'] == terminal['contract']['contract_sha256'],
         'approval, fact, permit and consumed result differ')
    origin = phase['RUNNING']
    need(identity['pid'] == origin['pid'] == custody['pid'] == wait4['pid'] == wait['pid'] == events['started']['pid'] and
         identity['start_ticks'] == custody['start_ticks'] and identity['scope'] == custody['scope'] == origin['scope'] and
         origin['uid'] == identity['uid'] == custody['uid'] == 61111, 'launcher/UID observation mismatch')
    need(wait4['wait_status'] == wait['returncode'] == terminal['launcher_returncode'] == 0 and
         terminal['custody'] == custody and custody['holder'] == 'reclaimer', 'original successful wait or custody missing')
    gate = timelines['retirement_handoff']
    stop = phase['STOPPING']['time_ns']
    issued = terminal['issued_ns']
    observed = wait['returned_ns']
    obtained = custody['recorded_ns']
    need(stop <= phase['PROCESS_QUIESCENT']['time_ns'] <= phase['NETWORK_QUIESCENT']['time_ns'] <= obtained <=
         wait4['reaped_monotonic_ns'] <= observed <= gate <= issued <= timelines['permit'] <= timelines['committed'],
         'custody, wait and permit ordering differs')
    begin, end = timelines['validation_begin'], timelines['validated']
    need(record['begin_ns'] <= begin <= end <= issued, 'validation escaped authorization join')
    if item['finalization'] == 'serial':
        need(gate <= begin, 'serial validation began before native wait and handoff')
    business = record['business']['result']
    if instance['application'] == 'configuration':
        need(business['consumer_uid'] == 1001, 'configuration deployed by unexpected UID')
        approved_state = {key: business['actual_health'][key] for key in ('service','environment','configuration_sha256')}
    else:
        approved_state = business['business_rows']
    business_state_sha = sha(json.dumps(approved_state, sort_keys=True, separators=(',', ':')).encode())
    return trial | {
        'consumer_state_sha256': business_state_sha, 'consumer_bytes': (folder/'consumer.tar').stat().st_size, 'actions': actions,
        'tools': tuple(Path(call['argv'][0]).name for call in read(folder/'native.json')),
        'runtime_identity': approval['runtime_identity'], 'reused_fact': events['validated']['reused_content_fact'],
        'object_sha256': fact['object_sha256'], 'wait4_ns': wait4['reaped_monotonic_ns'],
        'wait_observed_ns': observed, 'custody_recorded_ns': obtained, 'wait_with_handoff_returned_ns': gate,
        'validation_begin_ns': begin, 'validated_ns': end, 'permit_issued_ns': issued, 'exact_retirement_ns': retired,
        'service_start_ns': record['begin_ns'], 'validation_before_wait_ns': overlap(begin, end, record['begin_ns'], observed),
        'overlap_with_native_cleanup_ns': overlap(begin, end, stop, gate), 'validation_after_gate_ns': max(0, end - max(begin,gate)),
        'wait_from_start_ns': observed - record['begin_ns'], 'handoff_from_start_ns': gate - record['begin_ns'],
        'gate_minus_validated_ns': gate - end,
        **{key: metrics[key] for key in ('service_return_ns','read_completion_ns','business_completion_ns','validation_ns','permit_after_join_ns')}}


def summarize(trials, plan, blocks):
    cells = {}
    comparisons = {}
    for app, temp in itertools.product(plan['instances'], plan['temperatures']):
        group = [r for r in trials if r['instance'] == app and r['temperature'] == temp]
        for arm in ARMS:
            cohort = [r for r in group if r['finalization'] == arm]
            done = [r for r in cohort if r['status'] == 'completed']
            cells['/'.join((app, temp, arm))] = {
                'enrolled': len(cohort), 'completed': len(done), 'failures': [r for r in cohort if r['status'] != 'completed'],
                'validation_before_wait': sum(r['validation_before_wait_ns'] > 0 for r in done),
                'validation_finished_before_handoff': sum(r['gate_minus_validated_ns'] > 0 for r in done),
                'validation_overlapped_native_cleanup': sum(r['overlap_with_native_cleanup_ns'] > 0 for r in done),
                'fact_reused': sum(r['reused_fact'] for r in done), 'statistics': {
                    key: distribution([r[key] for r in done]) for key in METRICS} if done else {}}
        by_block = {(r['block'], r['finalization']): r for r in group}
        differences = []
        mismatches = []
        outcomes = {'both': 0, 'serial_only': 0, 'parallel_only': 0, 'neither': 0}
        for n in blocks:
            serial, parallel = (by_block[n, x] for x in ARMS)
            success = (serial['status'] == 'completed', parallel['status'] == 'completed')
            pattern = {(True,True): 'both', (True,False): 'serial_only', (False,True): 'parallel_only', (False,False): 'neither'}
            outcomes[pattern[success]] += 1
            if success != (True,True):
                continue
            mismatch = [key for key in ('actions','tools','runtime_identity','consumer_state_sha256') if serial[key] != parallel[key]]
            if mismatch:
                mismatches.append({'block': n, 'different_observations': mismatch})
            differences.append({key: serial[key] - parallel[key] for key in METRICS})
        comparisons[app+'/'+temp] = {'paired_completed': len(differences), 'business_outcomes': outcomes,
            'paired_work_mismatches': mismatches,
            'serial_minus_parallel_ns': {key: distribution([r[key] for r in differences]) for key in METRICS} if differences else {},
            'serial_slower': sum(r['service_return_ns'] > 0 for r in differences),
            'serial_faster': sum(r['service_return_ns'] < 0 for r in differences),
            'ties': sum(r['service_return_ns'] == 0 for r in differences)}
    return cells, comparisons


def verify(root, *, pilot=False):
    registration = read(root/'registration.json')
    plan = read(root/'plan.json')
    plan_sha = '3469d0063104dd3c67427b43c8df26faac6f8987c88910caf8cbbb95347b93c6'
    driver_sha = 'd379ec008ed1e3e55ae904c9baae14a6890742683f7b466b288e6baec632630f'
    need(digest(FREEZE) == FROZEN_SHA256 == registration['freeze_sha256'] == plan['freeze_sha256'], 'unregistered software')
    need(registration['pilot'] is pilot, 'wrong pilot/formal enrollment')
    need(digest(root/'plan.json') == registration['plan_sha256'] == plan_sha and
         digest(root/'run.py') == registration['driver_sha256'] == driver_sha and
         digest(root/'schedule.json') == registration['schedule_sha256'], 'plan, schedule or driver digest differs')
    frozen = read(FREEZE)['files']
    for verifier in ('experiments/verify_final_service_cost.py', 'experiments/verify_application_round.py'):
        need(digest(ART/verifier) == frozen[verifier], 'reused independent verifier differs from frozen source')
    reference_path = plan['reference_plan']
    need(digest(ART/reference_path) == frozen[reference_path], 'reference workload changed')
    fixture = read(ART/reference_path)['fixture']
    need(digest(ART/fixture) == frozen[fixture] == registration['fixture_sha256'], 'original application inputs changed')
    instances = read(root/'inputs.json')
    originals = read(ART/fixture)['instances']
    need(instances == {k: originals[k] for k in plan['instances']}, 'enrolled inputs differ')
    inventory = read(root/'evidence-hashes.json')
    actual = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p != root/'evidence-hashes.json'}
    need(set(inventory) == actual, 'archived file set differs from inventory')
    for name, expected in inventory.items():
        need(digest(root/name) == expected, 'raw evidence changed: ' + name)
    kernel = read(root/'host.json')['kernel'].strip()
    need(' 6.17.0-35-generic ' in kernel, 'kernel differs from the approved host')
    expected = []
    blocks = [0] if pilot else list(range(1, plan['blocks'] + 1))
    rng = random.Random(plan['seed'])
    for block in blocks:
        cells = list(itertools.product(plan['instances'], plan['temperatures'], plan['orders']))
        rng.shuffle(cells)
        expected.extend({'block': block, 'instance': app, 'temperature': temp, 'finalization': order,
                         'configuration': plan['configuration']} for app,temp,order in cells)
    need(read(root/'schedule.json') == expected and len(expected) == (8 if pilot else 240), 'enrollment changed')
    need({p.name for p in root.iterdir() if p.is_dir()} == {f'{i:04d}' for i in range(1, len(expected)+1)},
         'extra or missing subject directory')
    seen = set()
    trials = []
    previous_retire = 0
    for i, item in enumerate(expected, 1):
        trial = check_subject(root/f'{i:04d}', item, instances[item['instance']], seen)
        if trial['status'] == 'completed':
            need(previous_retire < trial['service_start_ns'], 'next job preceded earlier exact retirement')
            previous_retire = trial['exact_retirement_ns']
        trials.append({'trial': i, **trial})
    cells, comparisons = summarize(trials, plan, blocks)
    summary = {'status': 'verified', 'pilot': pilot, 'freeze_sha256': FROZEN_SHA256, 'plan_sha256': plan_sha,
               'driver_sha256': driver_sha, 'verifier_sha256': digest(Path(__file__)),
               'inventory_sha256': digest(root/'evidence-hashes.json'),
               'registration_sha256': digest(root/'registration.json'), 'kernel': kernel, 'enrolled': len(expected),
               'completed': len(seen), 'cells': cells, 'paired': comparisons,
               'interpretation': 'Blocks pair runs assigned the same task and cache temperature. The verifier compares observed native actions, tools, runtime and business state per pair and preserves mismatches. Clock overlap with cleanup is the intersection of validation and STOPPING through observed wait-with-handoff. A non-overlap remains in its assigned group; overlap is not an estimate of time saved. Differences are serial minus parallel.'}
    return summary, trials


def csv_bytes(rows):
    stream = io.StringIO(newline='')
    columns = list(dict.fromkeys(key for row in rows for key in row))
    writer = csv.DictWriter(stream, fieldnames=columns, lineterminator='\n')
    writer.writeheader()
    for row in rows:
        writer.writerow({key: json.dumps(value, separators=(',', ':')) if isinstance(value, tuple) else value
                         for key, value in row.items()})
    return stream.getvalue().encode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--pilot', action='store_true', help='verify the separate eight-run readiness cohort')
    parser.add_argument('--report', type=Path, help='write the verified report to a new file')
    parser.add_argument('--csv', type=Path, help='write all enrolled trials to a new CSV file')
    args = parser.parse_args()
    report, trials = verify(args.root, pilot=args.pilot)
    extract = csv_bytes(trials)
    report['trial_csv_sha256'] = sha(extract)
    outputs = [path for path in (args.report, args.csv) if path is not None]
    if any(path.exists() or path.resolve().is_relative_to(args.root.resolve()) for path in outputs) or len(set(map(Path.resolve,outputs))) != len(outputs):
        parser.error('outputs must be distinct new files outside the evidence directory')
    if args.csv:
        with args.csv.open('xb') as dest:
            dest.write(extract)
    result_text = json.dumps(report, indent=2, sort_keys=True) + '\n'
    if args.report is None:
        print(result_text, end='')
    else:
        with args.report.open('x') as dest:
            dest.write(result_text)
        print(f"Verified {report['completed']}/{report['enrolled']} business completions; CSV SHA256 {report['trial_csv_sha256']}")
