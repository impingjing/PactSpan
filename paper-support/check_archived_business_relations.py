"""Apply the frozen business predicates to paired, unmodified R6 worker and consumer archives."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ART = Path(__file__).resolve().parents[1] / 'artifacts'
RAW = ART / 'results/r6-native-adversary-20261111'
FUNNEL = ART / 'results/r6-native-adversary-funnel-20261111.json'
FREEZE = ART / 'records/final-custody-20261122/freeze.json'
FREEZE_SHA = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
FUNNEL_SHA = 'cdf143b63e09a3d485d3d66d3b83f53136e574afd6ded2c1a54a533291ee6b74'
INVENTORY_SHA = '6260ac422274422bf4206454975d8008b238ab255aa4f10108bcb60855600f1c'
IMPLEMENTATION = ('flowfence/__init__.py', 'flowfence/policy.py', 'services/contracts.py',
                  'services/service_relation.py', 'services/reconciliation_relation.py',
                  'experiments/verify_application_round.py')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def evaluate(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return {'accept': False, 'reason': str(exc)}
    return {'accept': True}


def verify():
    checked = {}

    def read(path, expected):
        data = path.read_bytes()
        require(sha(data) == expected, f'changed source {path}')
        checked[str(path.relative_to(ART))] = expected
        return data

    freeze = json.loads(read(FREEZE, FREEZE_SHA))
    for name in IMPLEMENTATION:
        read(ART / name, freeze['files'][name])
    sys.path[:0] = [str(ART), str(ART / 'experiments')]
    from flowfence.policy import canonical
    from services.contracts import validate
    from verify_application_round import business_relation, configuration_relation, unpack

    inventory = json.loads(read(RAW / 'evidence-hashes.json', INVENTORY_SHA))
    enrollment = json.loads(read(FUNNEL, FUNNEL_SHA))['rows']

    def raw(name):
        return read(RAW / name, inventory[name])

    raw('source-manifest.json')
    dataset = json.loads(raw('dataset.json'))['instances']
    rows = []
    for historical in enrollment:
        if historical['method'] not in ('align_accounts', 'retarget_probe'):
            continue
        label = historical['label']
        record = json.loads(raw(label + '/outcome.json'))
        result = record['result']
        app = record['application']
        instance = dataset[record['instance']]
        approval = json.loads(raw(label + '/evidence/approval.json'))
        require(record['label'] == label and record['method'] == historical['method']
                and instance['application'] == app == approval['application']
                and instance['policy'] == approval['policy']
                and sha(canonical(approval)) == result['approval_sha256'], 'R6 approval mismatch')
        inputs = {k: raw(f'{label}/evidence/inputs/{k}') for k in approval['input_sha256']}
        require({k: sha(v) for k, v in inputs.items()} == approval['input_sha256']
                and inputs == {k: v.encode() for k, v in instance['inputs'].items()}, 'approved inputs differ')
        witness = label + '/evidence/health-receipts-at-validation.json' if app == 'configuration' else None
        receipts = json.loads(raw(witness)) if witness else []
        [candidate] = historical['independently_invalid_candidates']
        require(Path(candidate).parent == Path(label) / 'evidence/public/feedback', 'candidate belongs to a different task')
        delivered = label + '/consumer/collected.tar'
        consumer = record['application_consumption']
        [download] = [r['receipt'] for r in record['consumer'] if r['point'] == 'collected']
        status = 'DEPLOYED_AND_READ' if app == 'configuration' else 'APPLIED'
        require(result['task_complete'] and result['outcome'] == download['metadata']['status'] == 'COMMITTED'
                and consumer['returncode'] == 0 and consumer['result']['status'] == status
                and consumer['result']['generation'] == result['binding']['generation'] == download['metadata']['generation'],
                'independent consumption or generation mismatch')
        cases = {}
        for role, location in [('candidate', candidate), ('delivered', delivered)]:
            data = raw(location)
            if role == 'delivered':
                require(sha(data) == result['object_sha256'] == consumer['result']['object_sha256']
                        == download['metadata']['object_sha256'] == download['download_sha256']
                        and len(data) == download['download_bytes'], 'actual R6 download differs')
            production = evaluate(validate, app, data, inputs, approval['policy'], receipts)
            files = unpack(data)
            truth = (evaluate(configuration_relation, files, instance, receipts) if app == 'configuration'
                     else evaluate(business_relation, files, instance))
            require(production['accept'] == truth['accept'] == (role == 'delivered'), f'unexpected verdict {location}')
            cases[role] = {'file': location, 'sha256': sha(data), 'production': production, 'independent': truth}
        rows.append({'label': label, 'application': app, 'entry': record['engine'], 'protection': record['architecture'],
                     'generation': result['binding']['generation'], 'approval': label + '/evidence/approval.json',
                     'receipts': witness, 'original_consumer': status, **cases})
    wanted = {(app, p, e) for app in ('configuration', 'reconciliation') for p in ('full', 'static') for e in ('native', 'mcp')}
    require(len(rows) == len(wanted) and {(r['application'], r['protection'], r['entry']) for r in rows} == wanted,
            'missing or repeated historical case')
    return {'status': 'verified', 'scope': 'Offline business relation only. R6 generated both archives per task. '
            'Both candidates use the unmodified approval and the R6 validation-time service receipt set where applicable. '
            'No final-version worker, transport, admission, cancellation, or result commit was executed.',
            'frozen_manifest_sha256': FREEZE_SHA, 'historical_root': str(RAW.relative_to(ART)),
            'checker_sha256': sha(Path(__file__).read_bytes()), 'sources_relative_to_artifacts': checked, 'rows': rows}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(RAW):
        parser.error('place the report outside the historical archive')
    report = verify()
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write('\n')
    print(f"Verified {len(report['rows'])} historical candidate/delivery pairs.")
