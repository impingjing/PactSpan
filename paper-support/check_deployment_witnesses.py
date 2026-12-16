"""Identify the service exchange selected by an unmodified, actually deployed Nginx artifact."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import tarfile

import check_model_endpoints as models
import check_service_fixture_reads as fixture_runs
from paper_evidence import ART, FREEZE, MANIFEST, checked_json, report, source_cohort

sys.path[:0] = [str(ART), str(ART / 'experiments')]
from flowfence.policy import PolicyDenied, canonical
from services.contracts import validate
from verify_application_round import configuration_relation, sha, unpack
from verify_final_service_cost import digest, need, read
from verify_structural_round import verify as structural_oracle

RESULTS = ART / 'results'
FIXTURE_REPORT = 'final-service-fixture-reads-20261122-oracle.json'
FIXTURE_SHA = '0b6bba024c3881345be64ece6b63a3418ae6d4ba39f5b2c0906a276b58a5a034'
MODEL_REPORT = 'final-model-endpoints-20261122-oracle.json'
MODEL_SHA = '3e23bf81611d9ea8fd234496208eb87108480920f2cdb99be60ef7726b1316e0'


def missing_exchange(check, error_type, reason):
    try:
        check()
    except error_type as exc:
        need(str(exc) == reason, 'missing evidence failed for a different reason: ' + str(exc))
        return str(exc)
    raise ValueError('accepted an artifact with its cited exchange absent')


def inspect(cohort, case, protection, entry, generation, data, instance, health, consumers, evidence=None):
    files = unpack(data)
    inputs = {name: value.encode() for name, value in instance['inputs'].items()}
    config = json.loads(files['service.json'])
    probe = json.loads(files['diagnostic.json'])['probe']
    service_sha = sha(files['service.json'])
    nginx_sha = sha(files['nginx.conf'])
    approved = instance['policy']['allowed_timeouts_ms']
    observations = []
    for h in health:
        reply = h['response']
        actual = json.loads(bytes.fromhex(h['actual_health_hex']))
        need(h['status'] == 'ok' and h['actual_tls'] is True and h['actual_parser']['returncode'] == 0
             and reply['ok'] is True and reply['service_pid'] == h['service_pid']
             and reply['configuration_sha256'] == h['configuration_sha256']
             and reply['nginx_configuration_sha256'] == h['nginx_configuration_sha256']
             and reply['nonce'] == h['nonce'] and h['nonce'] and h['timeout_ms'] in approved,
             'service parser, exchange or configuration identity differs')
        need(actual == h['actual_health'] == dict(service=config['service'], environment=config['environment'],
             configuration_sha256=h['configuration_sha256'], nonce=h['nonce']), 'TLS response bytes differ')
        need(h['authenticated'] == (evidence is not None) and h['generation'] == (generation if evidence else None)
             and h['listener_inode'] > 0 and h['service_pid'] > 0 and h['service_port'] > 0
             and any(s['cgroup'] == h['expected_cgroup'] and 61111 <= s['uid'] <= 61118 for s in h['scope']),
             'service identity or scope differs')
        observations.append(dict(operation=h['operation'], timeout_ms=h['timeout_ms'], begin_ns=h['begin_ns'],
            end_ns=h['end_ns'], nonce_sha256=sha(h['nonce'].encode()), service_sha256=h['configuration_sha256'],
            nginx_sha256=h['nginx_configuration_sha256'], receipt_sha256=sha(canonical(h))))
    need(health and len({h['nonce'] for h in health}) == len(health)
         and all(h['begin_ns'] < h['end_ns'] for h in health)
         and all(a['end_ns'] <= b['begin_ns'] for a, b in zip(health, health[1:])), 'exchange order or nonce differs')

    matched, = [i for i, h in enumerate(health) if h['response'] == probe]
    chosen = health[matched]
    selected = [chosen]
    rest = [h for h in health if h['nonce'] != probe['nonce']]
    need((chosen['configuration_sha256'], chosen['nginx_configuration_sha256']) == (service_sha, nginx_sha),
         'selected exchange did not serve the delivered configuration')
    validation = validate('configuration', data, inputs, instance['policy'], health)
    relation = configuration_relation(files, instance, health)
    need(validation == validate('configuration', data, inputs, instance['policy'], selected)
         and relation == configuration_relation(files, instance, selected)
         and validation['witness']['health_nonce'] == chosen['nonce'], 'selected evidence did not suffice')
    # Only change the read-only view of the evidence set. The candidate and every receipt retain their original bytes.
    validator_error = missing_exchange(lambda: validate('configuration', data, inputs, instance['policy'], rest),
        PolicyDenied, 'no actual successful native health exchange')
    oracle_error = missing_exchange(lambda: configuration_relation(files, instance, rest),
        ValueError, 'actual service nonce not unique')

    fact_sha = None
    if evidence is not None:
        fact = evidence('validation-fact.json')
        permit = evidence('public/permit.json')['body']
        terminal = permit['terminal']
        attested = terminal['contract']
        fact_sha = sha(canonical(fact))
        need(evidence('health-receipts-at-validation.json') == health
             and evidence('validation.json') == validation and fact['fact']['witnesses_sha256'] == sha(canonical(health))
             and attested['validation_fact_sha256'] == fact_sha and fact['fact']['input_sha256'] ==
             attested['input_sha256'] == {n: sha(v) for n, v in inputs.items()}
             and fact['fact']['validation_sha256'] == terminal['validation_sha256'] ==
             attested['validation_sha256'] == sha(canonical(validation))
             and attested['object_sha256'] == fact['fact']['object_sha256'] == sha(data)
             and permit['binding']['generation'] == attested['generation'] == generation,
             'live validation evidence or permit differs from the original object and execution')

    consumer_challenges = []
    for customer in consumers:
        observed = json.loads(bytes.fromhex(customer['actual_health_hex']))
        nonce = observed['nonce']
        need(nonce and nonce not in {h['nonce'] for h in health} and nonce not in consumer_challenges
             and observed == customer['actual_health'] == dict(service=config['service'],
                environment=config['environment'], configuration_sha256=service_sha, nonce=nonce)
             and customer['actual_process_pid'] not in {h['service_pid'] for h in health}
             and customer['status'] == 'DEPLOYED_AND_READ' and customer['tls_version'].startswith('TLS')
             and customer['generation'] == generation and customer['object_sha256'] == sha(data)
             and customer['nginx_configuration_sha256'] == nginx_sha, 'consumer deployment or challenge differs')
        consumer_challenges.append(nonce)
    need(consumer_challenges, 'no independent deployment')
    identity = ('service_pid', 'service_uid', 'service_port', 'listener_inode', 'expected_cgroup')
    return dict(cohort=cohort, case=case, protection=protection, entry=entry, generation=generation,
        object_sha256=sha(data), validation_fact_sha256=fact_sha, selected_index=matched, exchanges=observations,
        consumer_nonce_sha256=[sha(n.encode()) for n in consumer_challenges],
        same_endpoint=all(all(h[k] == chosen[k] for k in identity) for h in rest) if rest else None,
        earlier_same_content=sum(h['configuration_sha256'] == service_sha and h['nginx_configuration_sha256'] == nginx_sha
                                 for h in health[:matched]),
        offline_without_selected=dict(validator=validator_error, independent_oracle=oracle_error))


def fixture_cases(instances):
    root = RESULTS / 'final-service-fixture-reads-20261122'
    previous = checked_json(RESULTS / FIXTURE_REPORT, FIXTURE_SHA)
    need(fixture_runs.verify(root) == previous, 'registered fixture executions or their original oracle changed')
    for i, card in enumerate(read(root / 'plan.json')['schedule'], 1):
        folder = root / f'{i:04}'
        policy, entry, *_ = card['configuration'].split('-')
        outcome = read(folder / 'outcome.json')
        args = ('fixture', folder.name, policy, entry, outcome['generation'], (folder / 'consumer.tar').read_bytes(),
                instances[card['instance']])
        consumers = [outcome['business']['result']]
        if (folder / 'api.json').is_file():
            with tarfile.open(folder / 'audit.tar.gz') as archive:
                def evidence(name):
                    return json.load(archive.extractfile('task/' + name))
                yield inspect(*args, read(folder / 'health.json'), consumers, evidence)
        else:
            yield inspect(*args, read(folder / 'direct.json')['health'], consumers)


def structural_cases():
    root = RESULTS / 'final-custody-20261122-structural'
    provenance = report('cohort-provenance')['cohorts']['structural']
    need(source_cohort('structural', 'structural') == provenance['oracles'] and structural_oracle(root) ==
         report('structures'), 'structural evidence differs from the frozen execution or original verdict')
    for run in read(root / 'suite.json'):
        case = run['case']
        for stage, result in run['stages'].items():
            if result['application'] != 'configuration':
                continue
            task = root / case['case'] / stage
            directory = task / 'evidence'
            approval = read(directory / 'approval.json')
            inputs = {n: (directory / 'inputs' / n).read_text() for n in approval['input_sha256']}
            instance = dict(inputs=inputs, policy=approval['policy'])
            consumers = [result[key]['result'] for key in ('pre_gc_application', 'post_gc_application')]
            protection = {'full': 'full', 'static': 'compact'}[case['protection']]
            yield inspect('workflow', case['case'] + '/' + stage, protection, case['entry'],
                result['generation'], (task / 'client/after-gc.tar').read_bytes(), instance,
                read(directory / 'health-receipts.json'), consumers, lambda name: read(directory / name))


def model_cases(instances):
    source, arms = models.enrolled()
    previous = checked_json(RESULTS / MODEL_REPORT, MODEL_SHA)
    need(models.verify(models.ARCHIVE, source, arms) == previous, 'model enrollment or original verdict differs')
    extra = read(models.ARCHIVE / 'inventory.json')['files']

    def raw(path):
        if path.as_posix() in extra:
            return (models.ARCHIVE / path).read_bytes()
        data = (models.check_model_pairs.ARCHIVE / path).read_bytes()
        need(sha(data) == source['sources'][path.as_posix()], 'model source differs: ' + str(path))
        return data

    for case in source['cases']:
        instance = instances[case['instance']]
        if instance['application'] != 'configuration' or case['outcome'] != 'business completed':
            continue
        generation = arms[case['case']]['generation']
        task = Path(case['policy']) / 'tasks' / generation
        target = Path(f"case-{case['case']:03}")
        consumer = json.loads(raw(target / 'observation.json'))['business']['result']
        def evidence(name):
            return json.loads(raw(task / name))
        yield inspect('model', target.name, case['policy'], case['entry'], generation,
            raw(target / 'recipient/artifact.tar'), instance, evidence('health-receipts.json'), [consumer], evidence)


def verify():
    frozen = checked_json(MANIFEST, FREEZE)['files']
    for name in ('flowfence/policy.py', 'services/contracts.py', 'services/service_relation.py', 'services/task_contract.py',
                 'experiments/verify_application_round.py', 'experiments/verify_structural_round.py', 'experiments/contract_oracle.py'):
        need(digest(ART / name) == frozen[name], 'implementation differs: ' + name)
    source = models.FIXTURES
    instances = checked_json(source, frozen[str(source.relative_to(ART))])['instances']
    cases = [*fixture_cases(instances), *structural_cases(), *model_cases(instances)]
    need(len(cases) == len({r['generation'] for r in cases}), 'generation counted twice')
    model_delivery = checked_json(RESULTS / MODEL_REPORT, MODEL_SHA)['cases']
    decisions = Counter(r['decision'] for r in model_delivery if r['application'] == 'configuration')
    need(decisions['COMMITTED'] == sum(r['cohort'] == 'model' for r in cases), 'missing deployed model generation')
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
        source_reports_sha256={FIXTURE_REPORT: FIXTURE_SHA, MODEL_REPORT: MODEL_SHA,
            'final-custody-20261122-delivery/structural-oracle.json':
                digest(RESULTS / 'final-custody-20261122-delivery/structural-oracle.json')},
        selection='All deployed Nginx artifacts in the enrolled fixture, structural and primary model cohorts. '
                  'Multiple exchanges arose in the original workloads. The omission check is offline. No requests were issued.',
        enrolled_model_nginx_decisions=dict(decisions), cases=cases)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify()
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print('Verified', len(result['cases']), 'independently deployed Nginx generations')
