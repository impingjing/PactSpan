"""Read per-task retirement clauses, native arguments, receiver decisions and consumer evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tarfile

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
SEQUENCE = ['exact', 'exact', 'fenced-handoff', 'fenced-handoff', 'exact']
FIXTURE = 'records/r6-heldout-instances-20261111.json'
FROZEN = ('protocol/check_retirement_trace.py', 'experiments/verify_application_round.py', 'experiments/final_service_cost.py',
          'services/execution.py', 'services/task_contract.py', 'scripts/task_execution.py', 'build/ff-run', FIXTURE)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def load(path):
    return json.loads(path.read_bytes())


def inspect(path, index, plan, fixture, trace, business):
    policy = SEQUENCE[index - 1]
    mode = 'sync' if policy == 'exact' else 'async'
    enrolled, api, outcome, summary = (load(path / name) for name in
                                       ('enrolled.json', 'api.json', 'outcome.json', 'terminal-summary.json'))
    require(enrolled['freeze_sha256'] == FREEZE and enrolled['signed_policy'] == policy
            and enrolled['sequence_index'] == index and enrolled['configuration'] == 'full-native-' + mode
            and enrolled['instance'] == plan['instance']
            and all(enrolled[k] == outcome[k] for k in ('sequence_index', 'configuration', 'instance', 'signed_policy'))
            and outcome['status'] == 'completed' and api['task_complete'], 'enrollment or outcome mismatch')
    observed = trace.cohort_case(path)
    summary = summary['body']
    audit = path / 'audit.tar.gz'
    require(summary['audit']['fully_read_back'] and digest(audit) == summary['audit']['sha256'] == outcome['collected']['audit_sha256'],
            'audit differs from the collected receiver summary')
    permit = summary['permit']
    binding = summary['binding']
    terminal = permit['body']['terminal']
    with tarfile.open(audit, 'r:gz') as archive:
        def member(name):
            data = archive.extractfile(name).read()
            require(trace.sha(data) == summary['audit']['members'][name], 'collected audit member differs')
            return data

        signed = json.loads(member('task/public/task-contract.json'))
        grant = json.loads(member('task/public/grant.json'))['grant']
        derivation = json.loads(member('task/public/derivation.json'))
        approval = json.loads(member('task/approval.json'))
        budget = json.loads(member('task/public/authorization-budget.json'))
        command = json.loads(member('task/public/command.json'))
        contract = signed['contract']
        stage = contract['stages']['main']
        expect_inputs = {n: v.encode() for n, v in fixture['inputs'].items()}
        require(stage['application'] == approval['application'] == 'reconciliation' and stage['policy'] == fixture['policy']
                and stage['retirement_before_issue'] == policy and approval['engine'] == plan['entry']
                and all(member('task/inputs/' + n) == b and approval['input_sha256'][n] == trace.sha(b)
                        and contract['inputs'][stage['input_refs'][n]['input']]['sha256'] == trace.sha(b)
                        for n, b in expect_inputs.items()), 'approval, original input, or signed stage condition differs')
    def objhash(value):
        return trace.sha(trace.canonical(value))
    k = terminal['contract']
    require(objhash(contract) == api['contract_sha256'] == k['contract_sha256'] == approval['contract_sha256']
            == derivation['body']['contract_sha256'] and objhash(approval) == api['approval_sha256'] == terminal['approval_sha256']
            and objhash(derivation) == k['derivation_sha256'] and objhash(grant) == k['grant_sha256'] == binding['grant_sha256']
            and all(k[n] == derivation['body'][n] for n in ('stage','recipient','generation','grant_sha256','validator_sha256','relation_sha256')),
            'contract, execution grant, derivation, and terminal bindings do not agree')
    require(grant['task_id'] == binding['task_id'] and grant['recipients'] == [binding['recipient']]
            and grant['expires_unix'] == contract['expires_unix'] == permit['body']['expires_unix']
            == budget['contract_expires_unix'] and budget['execution_timeout_ms'] == plan['execution_ms']
            and budget['grant_lifetime_seconds'] == plan['authorization_seconds'], 'identity, recipient, or lifetime differs')
    require(command[command.index('--retirement') + 1] == api['retirement'] == mode and
            observed['uid'] == plan['uid'] == approval['uid'] and
            terminal['custody']['holder'] == ('launcher' if mode == 'sync' else 'reclaimer'), 'launcher or holder differs')
    inventory_ids = {r['id'] for r in summary['inventory']['programs']}
    def absent(fact):
        return fact['status'] == 'absent' and len(fact['checks']) == len(inventory_ids) and {
            (p['id'], p['errno']) for p in fact['checks']} == {(n, 2) for n in inventory_ids}
    require(absent(summary['absence']), 'missing exact lookup at collection')
    if policy == 'exact':
        require(absent(terminal['absence']) and terminal['retired']['time_ns'] == observed['retired_ns'] <= terminal['issued_ns'],
                'strict permit precedes exact disposition')
    decision, manifest = trace.committed(summary, permit)
    data = (path / 'consumer.tar').read_bytes()
    receipt = outcome['business']['result']
    business.business_relation(business.unpack(data), fixture)
    expected = business.expected_business(fixture)[1]
    rows = [[*key, v['invoice_cents'], v['payment_cents'], v['outstanding_cents'], v['status']] for key,v in sorted(expected.items())]
    require(receipt['generation'] == observed['generation'] and receipt['status'] == 'APPLIED'
            and receipt['retry'] == 'ALREADY_APPLIED' and receipt['business_rows'] == rows
            and receipt['object_sha256'] == manifest['object_sha256'] == trace.sha(data) == k['object_sha256'],
            'posted ledger or generation mismatch')
    task = Path(api['folder'])
    require(task.name == observed['generation'] and task.parent.name == 'tasks', 'unexpected task root')
    read_ns = outcome['download']['result']['end_ns']
    return {**observed, 'policy': policy, 'launcher_retirement': mode, 'holder': terminal['custody']['holder'],
            'contract_sha256': objhash(contract), 'signed_contract_file_sha256': summary['audit']['members']['task/public/task-contract.json'],
            'grant_sha256': binding['grant_sha256'], 'permit_sha256': objhash(permit), 'ledger_sha256': trace.sha(data),
            'ledger_posted_rows': len(rows), 'commit_ns': decision, 'permit_ns': terminal['issued_ns'],
            'download_end_ns': read_ns, 'commit_before_retired': decision < observed['retired_ns'],
            'exact_program_count': len(inventory_ids), 'holder_start_ticks': terminal['custody']['start_ticks'],
            'launcher_pid': terminal['custody']['pid'], 'service_path': str(task.parent.parent)}


def verify(root):
    manifest = ART / 'records/final-custody-20261122/freeze.json'
    require(digest(manifest) == FREEZE, 'frozen manifest changed')
    frozen = load(manifest)['files']
    sources = {n: digest(ART / n) for n in FROZEN}
    require(all(v == frozen[n] for n,v in sources.items()), 'frozen implementation or oracle differs')
    sys.path[:0] = [str(ART/'protocol'), str(ART/'experiments')]
    import check_retirement_trace as trace
    import verify_application_round as business

    data = load(root/'evidence-hashes.json')
    expected_names = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p != root/'evidence-hashes.json'}
    require(set(data) == expected_names and all(digest(root/k) == v for k,v in data.items()), 'incomplete or changed raw evidence')
    reg, plan = (load(root/n) for n in ('registration.json','plan.json'))
    driver = SUPPORT / 'run_signed_retirement.py'
    require(reg['freeze_sha256'] == FREEZE and reg['driver_sha256'] == digest(driver) and reg['plan_sha256'] == digest(root/'plan.json')
            and plan['sequence'] == SEQUENCE and plan['service_default'] == 'async' and plan['uid'] == 61111
            and plan['instance'] == 'reconciliation-h00' and plan['entry'] == 'native' and plan['execution_ms'] == 60000
            and plan['authorization_seconds'] == 180, 'registration, schedule or service default differs')
    folders = sorted(p for p in root.iterdir() if p.is_dir())
    require([p.name for p in folders] == [f'{i:04d}' for i in range(1,6)], 'unexpected set of enrolled tasks')
    fixture = load(ART/FIXTURE)['instances'][plan['instance']]
    tasks = [inspect(p,i,plan,fixture,trace,business) for i,p in enumerate(folders,1)]
    require(len({row['generation'] for row in tasks}) == len(tasks) == len({(r['launcher_pid'],r['holder_start_ticks']) for r in tasks})
            and len({r['ledger_sha256'] for r in tasks}) == 1 and len({r['service_path'] for r in tasks}) == 1
            and all(a['scope'] == b['scope'] and a['retired_ns'] <= b['bound_ns'] for a,b in zip(tasks,tasks[1:])),
            'generation, service, ledger or same-UID reuse across neighbors differs')
    return {'status':'verified','freeze_sha256':FREEZE,'driver_sha256':reg['driver_sha256'],'checker_sha256':digest(Path(__file__)),
            'inventory_sha256':digest(root/'evidence-hashes.json'),'registration_sha256':digest(root/'registration.json'),
            'plan_sha256':reg['plan_sha256'],'frozen_sources_sha256':sources,'service_default':plan['service_default'],
            'scope':'Per-generation policy on five ordinary jobs using one reserved UID and service. Reuse is sequenced. '
                    'An authorized handoff allows early delivery; observed ordering is reported separately. '
                    'The checker cross-links archived signed records and frozen service observations; issuer MAC keys are not exported.',
            'rows':tasks}


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('evidence',type=Path)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    root=args.evidence.resolve()
    if args.output.resolve().is_relative_to(root):
        p.error('write the new report outside the raw archive')
    report=verify(root)
    with args.output.open('x') as stream:
        json.dump(report,stream,indent=2,sort_keys=True)
        stream.write('\n')
    print('Verified five signed task retirement conditions.')
