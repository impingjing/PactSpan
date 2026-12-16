"""Join scoped read returns to independent service, publication and recipient observations."""
import argparse
from collections import Counter
from itertools import product
import json
import os
from pathlib import Path

from check_service_fixture_reads import ART, SUPPORT, FREEZE, kernel_window, need, read, digest
from check_validator_delivery import case


def verify(root):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    need(digest(manifest) == FREEZE, 'wrong execution manifest')
    frozen = read(manifest)['files']
    fixture = ART/'records/r6-heldout-instances-20261111.json'
    instances = read(fixture)['instances']
    plan, reg = read(root/'plan.json'), read(root/'registration.json')
    need(plan['freeze_sha256'] == FREEZE and plan['fixture_sha256'] == digest(fixture) and
         (plan['worker_budget_s'], plan['original_release_s']) == (60, 180) and
         reg['plan_sha256'] == digest(root/'plan.json'), 'registration or execution limits differ')
    for name in ('experiments/native_cost_subject.py', 'experiments/final_service_cost.py',
                 'services/contracts.py', 'services/service_relation.py', 'services/nginx_service.py',
                 'services/application_consumer.py', 'experiments/verify_application_round.py'):
        need(digest(ART/name) == frozen[name], 'source differs: ' + name)
    sources = {'run_validator_service_reads.py', 'run_service_fixture_reads.py', 'run_retirement_callbacks.py',
               'run_validator_delivery.py', 'validator_only_delivery.py', 'service_fixture_reads.bt'}
    need(set(reg['sources']) == sources and all(v == digest(root/k) == digest(SUPPORT/k)
            for k, v in reg['sources'].items()), 'enrolled instrumentation differs')
    inventory = read(root/'evidence-hashes.json')
    actual = {str(p.relative_to(root)): digest(p) for p in root.rglob('*') if p.is_file()
              and p != root/'evidence-hashes.json'}
    need(inventory == actual, 'archived measurements differ')
    deck = plan['schedule']
    names = ('configuration-h00', 'configuration-h01')
    population = Counter((r['block'], r['instance'], r['arm']) for r in deck)
    need(population == Counter(product((1, 2), names, ('host', 'validator'))) and
         all((r['temperature'], r['witness'], r['cohort']) == ('warm', 'delayed', 'availability') for r in deck),
         'missing or unexpected condition')
    first = Counter()
    for left, right in zip(deck[::2], deck[1::2], strict=True):
        need((left['block'], left['instance']) == (right['block'], right['instance']) and
             left['arm'] != right['arm'], 'unmatched pair')
        first[left['instance'], left['arm']] += 1
    need(first == Counter(product(names, ('host', 'validator'))), 'unbalanced run order')
    rows = []
    for index, card in enumerate(deck, 1):
        folder = root/f'{index:04}'
        result = case(folder, card, instances[card['instance']], reg['start_ns'])
        observer, events = kernel_window(folder/'observer')
        raw = read(folder/'direct.json')
        identity, scope = read(folder/'inodes.json'), read(folder/'scope.json')
        files = identity['files']
        device = os.major(scope['device']) << 20 | os.minor(scope['device'])
        prefix = f"#define FIXTURE_DIR_DEV {device}\n#define FIXTURE_DIR_INO {scope['inode']}\n"
        need((folder/'probe.bt').read_bytes() == prefix.encode() + (root/'service_fixture_reads.bt').read_bytes()
             and identity['service'] == 'client/direct/service-test' and set(files) == {'setup', 'live'}
             and all(f['regular'] and f['device'] == scope['device'] for f in files.values())
             and files['setup']['inode'] != files['live']['inode'] and files['setup']['size'] == files['live']['size'] > 0
             and (files['setup']['uid'], files['live']['uid']) == (0, 62001)
             and all(files[e['file']]['inode'] == e['inode'] for e in events), 'file or kernel scope differs')
        need(reg['start_ns'] < observer['ready_ns'] <= result['start_ns'] <= identity['time_ns']
             <= observer['stop_request_ns'] and result['business_end_ns'] <= observer['stop_request_ns'],
             'observer did not span publication and deployment')
        master_windows = []
        for h in raw['health']:
            matches = [e for e in events if h['begin_ns'] <= e['ns'] <= h['end_ns'] and e['file'] == 'live'
                       and e['comm'] == 'nginx' and e['uid'] == h['service_uid'] and e['pid'] == h['service_pid']]
            master_windows.append(dict(operation=h['operation'], pid=h['service_pid'], begin_ns=h['begin_ns'],
                                       end_ns=h['end_ns'], master_reads=len(matches)))
        need(master_windows and all(w['master_reads'] > 0 for w in master_windows),
             'a completed TLS operation lacks a matching service PID read')
        offer = result['first_check_or_offer_ns']
        need(all(w['end_ns'] <= result['stage_durable_ns'] <= offer for w in master_windows),
             'service, durable stage and first publication attempt out of order')
        rows.append(dict(block=card['block'], instance=card['instance'], arm=card['arm'],
                         generation=result['generation'], worker_uid=raw['worker_uid'], file_identities=files,
                         reads=events, worker_reads=sum(e['uid'] == raw['worker_uid'] for e in events),
                         reads_during_or_after_first_offer=sum(e['ns'] >= offer for e in events), tls=master_windows,
                         first_check_or_offer_ns=offer, first_disposition=result['first_disposition'],
                         first_bytes=result['first_bytes'], last_bytes=result['last_bytes'],
                         stage_durable_ns=result['stage_durable_ns'], object_sha256=result['object_sha256'],
                         business=result['business']))
    need(len({r['generation'] for r in rows}) == len(rows), 'duplicate execution')
    return dict(status='verified', freeze_sha256=FREEZE, kernel=reg['kernel'], rows=rows,
                verifier_sha256=digest(Path(__file__)), raw_inventory_sha256=digest(root/'evidence-hashes.json'),
                registration_sha256=digest(root/'registration.json'),
                scope='Positive vfs_read returns on two known service inodes in ordinary delayed-witness tasks. '
                'The receiver observations refer to the published application object.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(len(report['rows']), 'service-file observations matched to publication and independent deployment')
