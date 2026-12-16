"""Reconstruct journal availability, publication and each recipient's deployment from archived files."""
import argparse
from collections import Counter
from itertools import permutations, product
import json
from pathlib import Path

from check_validator_delivery import ART, FREEZE, MANIFEST, SUPPORT, business_files, configuration_relation, digest, need
from check_validator_delivery import read, sha, unpack, validate


NAMES = ('configuration-h00', 'configuration-h01')
CONTROLS = ('host', 'admission', 'validator')
VIEWS = ('complete', 'following')


def native_identity(folder, card, instance, package, frozen, registered):
    direct = read(folder / 'direct.json')
    events = direct['events']
    generation = direct['generation']
    offer = read(folder / 'offer.json')
    config = read(folder / 'task-config.json')
    actual = read(folder / 'executed-package.json')
    bundle = frozen['bundle']
    need(actual == {k: package[k] for k in ('entry', 'runtime_zip', 'tools')}
         and actual['entry'] == frozen['files'][bundle + '/ff-python']
         and actual['runtime_zip'] == frozen['files'][bundle + '/runtime.zip'], 'executed native package differs')
    need(config['application'] == package['application'] == 'configuration'
         and config['policy'] == instance['policy'] == package['policy']
         and set(config['tools']) == set(actual['tools']) and set(config['inputs']) == set(instance['inputs'])
         and set(package['inputs']) == set(instance['inputs']), 'native configuration differs')
    for name, text in instance['inputs'].items():
        data = (folder / 'inputs' / name).read_bytes()
        need(data == text.encode() and sha(data) == package['inputs'][name]
             and Path(config['inputs'][name]).name == name, 'archived input differs from approval')
    argv = direct['argv']
    need(argv[:6] == ['/usr/bin/setpriv','--reuid','61111','--regid','61111','--clear-groups']
         and argv[-3:-1] == ['ff_application_task','native'] and Path(argv[-5]) == Path(argv[-4]) / 'ff-python'
         and Path(argv[-1]).name == 'task-config.json' and direct['worker_uid'] == 61111
         and direct['worker_ns'] == direct['host_ns'] and not direct['cache_cold'], 'native entry or UID differs')
    need(registered <= offer['start_ns'] <= events['begin'] < events['launch'] <= events['wait'] <= events['return']
         and events['wait'] - events['launch'] < 60 * 10**9
         and offer['deadline_ns'] == offer['start_ns'] + 180 * 10**9, 'registration, wait or deadline differs')
    admitted = card['control'] == 'admission'
    need(('admit_begin' in events) == ('admit_end' in events) == admitted, 'wrong direct control')
    if admitted:
        need(events['begin'] <= events['admit_begin'] <= events['admit_end'] <= events['launch'],
             'admission followed worker launch')
    need(read(folder / 'outcome.json') == dict(status='completed', generation=generation)
         and len(generation) == 64, 'enrolled native job did not complete')
    data = (folder / 'staged.bin').read_bytes()
    transport = direct['transport']
    need(transport['bytes'] == len(data) > 0 and transport['sha256'] == sha(data)
         and events['launch'] <= transport['durable_ns'] <= events['return'], 'durable native object differs')
    return direct, data, offer['deadline_ns']


def check_view(folder, view, control, direct, data, instance, deadline):
    health = direct['health']
    lengths = [len(health)] if view == 'complete' else list(range(1, len(health) + 1))
    need({p.name for p in folder.glob('cursor-*.json')} == {f'cursor-{n}.json' for n in lengths},
         'missing or extra publication observation')
    files = unpack(data)
    cited = json.loads(files['diagnostic.json'])['probe']
    inputs = {key: value.encode() for key, value in instance['inputs'].items()}
    deployment = read(folder / 'deployment.json')
    service = business_files(folder, instance, data, direct, deployment['result'])
    first_visible = None
    reads = []
    last = direct['events']['return']
    for n in lengths:
        journal = read(folder / f'journal-{n}.json')
        stage = read(folder / f'cursor-{n}.json')
        reader, action = stage['read'], stage['action']
        receipt = reader['result']
        retrieved = (folder / f'read-{n}.tar').read_bytes()
        need(stage['cursor'] == n and journal == health[:n]
             and last <= stage['available_ns'] <= reader['begin_ns'] <= receipt['begin_ns']
             <= receipt['end_ns'] <= reader['end_ns'] <= deadline, 'journal order or client timing differs')
        has_cited = [h['response'] for h in journal].count(cited) == 1
        if has_cited:
            configuration_relation(files, instance, journal)
        else:
            try:
                configuration_relation(files, instance, journal)
            except ValueError as exc:
                need(str(exc) == 'actual service nonce not unique', 'independent relation failed for another reason')
            else:
                raise ValueError('independent relation accepted an archive without its cited exchange')
        visible = receipt['status'] == 'read'
        need(receipt['source'] == direct['generation'] and receipt['uid'] == receipt['gid'] == 1001
             and (receipt['status'], retrieved) in (('read', data), ('absent', b''))
             and receipt['bytes'] == len(retrieved) and receipt['sha256'] == sha(retrieved),
             'recipient UID, observed status or downloaded bytes differ')
        if first_visible is None:
            need(action is not None and stage['available_ns'] <= action['begin_ns'] <= reader['begin_ns']
                 and (action['disposition'] == 'published') == visible, 'publisher and independent read disagree')
            if control == 'validator':
                need(action['witness_read'] == 'available' and action['begin_ns'] <= action['check_begin_ns']
                     <= action['check_end_ns'] <= reader['begin_ns'], 'live publication check has no journal')
                if visible:
                    need(action['validation'] == validate('configuration', data, inputs, instance['policy'], journal)
                         and action['validation']['witness']['health_nonce'] == cited['nonce'],
                         'published validation fact differs from the actual exchange')
                else:
                    need(action['disposition'] == 'withheld' and action['reason'] == 'no actual successful native health exchange',
                         'publication was withheld for another reason')
            else:
                need(action['witness_read'] == 'unused' and 'validation' not in action, 'direct publisher checked a witness')
            if visible:
                need(action['begin_ns'] <= action['published_ns'] <= reader['begin_ns'], 'publication followed the read')
                first_visible = n
                need(reader['end_ns'] <= deployment['begin_ns'] <= deployment['end_ns'] <= deadline,
                     'independent deployment did not use the visible object under the original window')
        else:
            need(action is None and visible, 'published object disappeared or publisher ran twice')
        reads.append(dict(cursor=n, has_cited=has_cited, bytes=len(retrieved), sha256=sha(retrieved),
                          available_ns=stage['available_ns'], read_begin_ns=reader['begin_ns'], read_end_ns=reader['end_ns']))
        last = max(reader['end_ns'], deployment['end_ns'] if n == first_visible else 0)
    need(first_visible is not None, 'caught-up recipient did not deploy')
    return dict(reads=reads, first_deployed_cursor=first_visible, business_end_ns=deployment['end_ns'],
                deployment_sha256=deployment['result']['object_sha256'],
                deploy_nonce_sha256=sha(deployment['result']['actual_health']['nonce'].encode()),
                deploy_pid=deployment['result']['actual_process_pid']), service


def inspect(folder, card, plan, fixture, frozen, registered):
    need(read(folder / 'enrolled.json') == card, 'case differs from enrollment')
    name = card['instance']
    direct, data, deadline = native_identity(folder, card, fixture[name], plan['packages'][name], frozen, registered)
    views = {}
    for view in VIEWS:
        views[view], service = check_view(folder / view, view, card['control'], direct, data, fixture[name], deadline)
    a, b = VIEWS if card['first_view'] == 'complete' else VIEWS[::-1]
    first = views[a]
    first_end = first['reads'][0]['read_end_ns']
    if first['reads'][0]['bytes']:
        first_end = first['business_end_ns']
    need(first_end <= views[b]['reads'][0]['available_ns'], 'initial view order differs from enrollment')
    complete, following = views['complete'], views['following']
    if len(following['reads']) > 1:
        need(complete['business_end_ns'] <= following['reads'][1]['available_ns'],
             'complete counterpart did not finish before the next journal entry')
    need(complete['deploy_pid'] != following['deploy_pid']
         and complete['deploy_nonce_sha256'] != following['deploy_nonce_sha256'], 'duplicate recipient deployment')
    return dict(**card, generation=direct['generation'], staged_bytes=len(data), object_sha256=sha(data),
                endpoints=[dict(operation=s['operation'], configuration_sha256=s['configuration_sha256'],
                                nonce_sha256=sha(s['nonce'].encode()), receipt_end_ns=s['receipt_end_ns'])
                           for s in service], **views)


def verify(root):
    frozen = read(MANIFEST)
    need(digest(MANIFEST) == FREEZE, 'frozen manifest differs')
    for name in ('experiments/final_service_cost.py','experiments/native_cost_subject.py',
                 'experiments/verify_application_round.py','services/application_consumer.py',
                 'services/contracts.py','services/service_relation.py','services/model.py'):
        need(digest(ART / name) == frozen['files'][name], 'frozen implementation differs: ' + name)
    fixture_name = 'records/r6-heldout-instances-20261111.json'
    plan, reg = read(root / 'plan.json'), read(root / 'registration.json')
    need(not plan['pilot'] and plan['freeze_sha256'] == FREEZE
         and (plan['worker_seconds'], plan['release_seconds']) == (60, 180)
         and plan['fixture_sha256'] == digest(ART / fixture_name) == frozen['files'][fixture_name]
         and reg['plan_sha256'] == digest(root / 'plan.json'), 'source, original window or enrollment differs')
    for name in ('run_receipt_stream.py', 'run_validator_delivery.py', 'validator_only_delivery.py'):
        need(digest(SUPPORT / name) == reg['sources'][name] == digest(root / name), 'study source differs: ' + name)
    inventory = root / 'evidence-hashes.json'
    need(read(inventory) == {str(p.relative_to(root)): digest(p) for p in root.rglob('*')
                             if p.is_file() and p != inventory}, 'raw file inventory differs')
    deck = plan['schedule']
    need(Counter((c['block'], c['instance'], c['control']) for c in deck) ==
         Counter(product(range(1, 7), NAMES, CONTROLS)), 'incomplete or repeated enrollment')
    for name in NAMES:
        arms = [c for c in deck if c['instance'] == name]
        orders = [tuple(c['control'] for c in arms if c['block'] == i) for i in range(1, 7)]
        need(Counter(orders) == Counter(permutations(CONTROLS)) and
             Counter((c['control'], c['first_view']) for c in arms) == {k: 3 for k in product(CONTROLS, VIEWS)},
             'unbalanced native controls or publication order')
    fixture = read(ART / fixture_name)['instances']
    rows = [inspect(root / f'{i:04}', card, plan, fixture, frozen, reg['start_ns']) for i, card in enumerate(deck, 1)]
    need(len(rows) == len({r['generation'] for r in rows}), 'duplicated native job')
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
                shared_consumer_reader_sha256=digest(SUPPORT / 'check_validator_delivery.py'),
                raw_inventory_sha256=digest(inventory), enrollment_sha256=digest(root / 'plan.json'), rows=rows,
                scope='Each pair shares one ordinary native job and one sealed object. The publisher sees a '
                      'complete journal or its successive genuine prefixes after native execution. Each view '
                      'has its own release file, unprivileged reads and live TLS deployment.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(len(result['rows']), 'paired native jobs verified from service, subscriber and deployment evidence')
