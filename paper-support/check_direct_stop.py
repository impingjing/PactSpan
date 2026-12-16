"""Reconstruct direct worker exits, staged bytes, recipient opens and real TLS deployments."""
import argparse
from collections import Counter
import errno
from itertools import product
import json
from pathlib import Path
import re
import signal
import tarfile

from check_validator_delivery import ART, FREEZE, MANIFEST, SUPPORT, business_files, configuration_relation
from check_validator_delivery import digest, need, read, sha, unpack, validate


ARMS = ('host', 'validator', 'admission')
POINTS = ('frame_header', 'durable_object')


def reader(folder, name, view, generation, job, lower, upper):
    client, storage = view['reader'], view['store']
    obs = client['result']
    need(lower <= client['begin_ns'] and client['end_ns'] <= storage['begin_ns'] <= storage['end_ns'] <= upper
         and obs['uid'] == obs['gid'] == 1001 and obs['groups'] == [] and obs['pid'] > 0,
         'reader identity or observation interval differs')
    paths = {'stage': job/'native/received/object.bin', 'release': job/'releases'/generation}
    data = {}
    for kind, path in paths.items():
        action = obs['opens'][kind]
        data[kind] = (folder/f'{name}-{kind}.bin').read_bytes()
        need(Path(action['path']) == path and client['begin_ns'] <= action['begin_ns'] <= action['end_ns'] <= client['end_ns']
             and action['bytes'] == len(data[kind]) and action['sha256'] == sha(data[kind])
             and action['errno'] in (0, errno.ENOENT, errno.EACCES) and (action['errno'] == 0 or not data[kind]),
             'file open differs from saved client bytes')
    data['store'] = (folder/f'{name}-store.bin').read_bytes()
    need(storage['directory_uid'] == 0 and storage['directory_mode'] == 0o700 and
         storage['bytes'] == len(data['store']) and storage['sha256'] == sha(data['store'])
         and storage['present'] == bool(data['store']), 'server object or directory differs')
    if storage['present']:
        need(storage['uid'] == 0 and storage['mode'] == 0o400 and storage['inode'] > 0,
             'stored object identity differs')
    if data['stage']:
        need(data['stage'] == data['store'], 'recipient raw bytes differ from the stored object')
    return data


def verify_stage(data, final):
    receipt = final['receipt']
    if not data:
        need(receipt is None and not final['chunks'] and 'directory_sync_end_ns' not in final['progress'],
             'empty store readback disagrees with endpoint')
        return
    evidence = final['progress']
    order = ['accepted_ns', 'frame_complete_ns', 'eof_ns', 'file_sync_begin_ns', 'file_sync_end_ns',
             'directory_sync_begin_ns', 'directory_sync_end_ns']
    clocks = [evidence[k] for k in order] + [receipt['durable_ns']]
    need(clocks == sorted(clocks) and receipt['bytes'] == len(data) and receipt['sha256'] == sha(data),
         'durable stage receipt differs from stored bytes')
    offset = 0
    for chunk in final['chunks']:
        end = offset + chunk['length']
        need(chunk['offset'] == offset < end <= len(data) and sha(data[offset:end]) == chunk['sha256']
             and evidence['accepted_ns'] <= chunk['time_ns'] <= evidence['frame_complete_ns'], 'receiver range differs')
        offset = end
    need(offset == len(data), 'incomplete received object')


def case(folder, card, instance, plan, registered):
    need(read(folder/'enrolled.json') == card and not (folder/'failure.json').exists(), 'failed or changed enrollment')
    row, budget, config = read(folder/'observed.json'), read(folder/'offer.json'), read(folder/'task-config.json')
    gen, argv, package = row['generation'], row['argv'], plan['package']
    source = Path(argv[-1]).parent
    job = source.parent
    need(re.fullmatch('[0-9a-f]{64}', gen) and source.name == 'native' and job.name.startswith('job-') and
         argv[:6] == ['/usr/bin/setpriv','--reuid','61111','--regid','61111','--clear-groups'] and
         argv[-3:-1] == ['ff_application_task', 'native'] and Path(argv[-5]) == Path(argv[-4])/'ff-python'
         and config['application'] == 'configuration' and config['policy'] == instance['policy'] and
         config['artifact_endpoint'] == row['before']['endpoint'] and row['before']['endpoint'][0] == '127.0.0.1'
         and set(config['inputs']) == set(package['inputs']) == set(instance['inputs']) and
         row['package'] == {k:package[k] for k in ('entry', 'runtime_zip', 'tools')},
         'entry, real artifact endpoint or approved package differs')
    for name, original in instance['inputs'].items():
        data = (folder/'inputs'/name).read_bytes()
        need(data == original.encode() and sha(data) == package['inputs'][name] and
             Path(config['inputs'][name]) == source/'inputs'/name, 'native input differs')
    parent, child = row['members']
    need(row['worker_pid'] == parent['pid'] == child['ppid'] == parent['session'] == child['session'] and
         parent['children'] == [child['pid']] and not child['children'] and parent['uid'] == child['uid'] == 61111
         and parent['exe_sha256'] == package['entry'] and child['exe_sha256'] == package['tools']['upload'],
         'kernel process identity or upload executable differs')
    launch = row['launch']
    a, b = row['barrier']['held_ns'], row['barrier']['resumed_ns']
    need('observer_timed_out' not in row['barrier'] and registered <= budget['begin_ns'] <= launch['begin'] < launch['launch'] < a < b
         and b - launch['launch'] < 60*10**9 and row['end_ns'] < budget['deadline_ns'] == budget['begin_ns'] + 180*10**9,
         'registered observation boundary or deadline differs')
    admitted = card['control'] == 'admission'
    need(('admit_begin' in launch) == ('admit_end' in launch) == admitted, 'wrong admission control')
    if admitted:
        need(launch['begin'] <= launch['admit_begin'] <= launch['admit_end'] <= launch['launch'], 'admission order differs')
    bef, aft = row['before'], row['after']
    late = card['point'] == 'durable_object'
    need(not bef['staged'] and bef['expected'] > 0 and 'receipt_sent_ns' not in bef['progress']
         and bef['progress']['accepted_ns'] < a and aft['progress']['accepted_ns'] == bef['progress']['accepted_ns']
         and ('frame_complete_ns' in bef['progress']) == late and (bef['receipt'] is not None) == late
         and ('directory_sync_end_ns' in bef['progress']) == late, 'sample did not hold the specified live receiver')
    if late:
        need(bef['progress']['directory_sync_end_ns'] <= bef['receipt']['durable_ns'] <= a
             and bef['receipt'] == aft['receipt'], 'post-durability point differs')
    if 'receipt_sent_ns' in aft['progress']:
        need(aft['progress']['receipt_sent_ns'] >= b, 'receiver replied before release')
    lower = a
    if card['decision'] == 'stop':
        stop = row['stop']
        need(a <= stop['requested_ns'] <= stop['exited_ns'] < b and stop['signal'] == signal.SIGTERM
             and stop['exited_pidfds'] == len(row['members']) and row['worker_returncode'] == -signal.SIGTERM
             and row['worker_error'] == 'native process failed' and row['publication'] is None
             and not (folder/'direct.json').exists(), 'stop acknowledgment, failed wait or publication differs')
        lower = stop['exited_ns']
    else:
        need(row['stop'] is row['worker_error'] is None and row['worker_returncode'] == 0, 'worker did not exit normally')
    held = reader(folder, 'held', row['views']['held'], gen, job, lower, b)
    finished = reader(folder, 'finished', row['views']['finished'], gen, job, b, row['end_ns'])
    need(bool(held['store']) == late and
         (not held['store'] or held['store'] == finished['store']), 'held server object or publication order differs')
    if held['store']:
        need(row['views']['held']['store']['inode'] == row['views']['finished']['store']['inode'],
             'stored object replaced between reads')
    verify_stage(finished['store'], aft)
    if finished['store']:
        need(len(finished['store']) == bef['expected'], 'final extent differs from admitted frame')
    if not plan['pilot']:
        health = read(folder/'service-log.json')
        calls = [json.loads(s) for s in (folder/'native-calls.jsonl').read_bytes().splitlines()]
        checks = [c for c in calls if Path(c['argv'][0]).name == 'curl']
        need(checks and len(checks) == len(health) and all(c['begin_ns'] <= h['begin_ns'] <= h['end_ns'] < a
             and h['status'] == 'ok' and h['service_pid'] > 0 and h['actual_tls']
             and json.loads(bytes.fromhex(h['actual_health_hex'])) == h['actual_health']
             and h['actual_health']['nonce'] == h['nonce']
             and any(s['uid'] == parent['uid'] and s['cgroup'] == h['expected_cgroup'] for s in h['scope'])
             for c,h in zip(checks,health,strict=True)), 'missing pre-stop native health exchange')
        if finished['store']:
            configuration_relation(unpack(finished['store']), instance, health)
        need(row['receiver_shutdown_ns'] is not None and
             (row['receiver_shutdown_ns'] <= b) == row['barrier']['receiver_stop_set_at_resume'],
             'receiver shutdown at resume differs')
    if card['decision'] == 'continue':
        offered, work = row['publication'], read(folder/'direct.json')
        need(finished['release'] == finished['store'] and finished['release'] and
             work['generation'] == gen and work['transport'] == aft['receipt'] and
             b <= work['events']['wait'] <= work['events']['return'] <= offered['begin_ns'] <= offered['published_ns']
             <= row['views']['finished']['reader']['begin_ns'] and offered['disposition'] == 'published',
             'successful wait or publication does not match the client')
        if not plan['pilot']:
            need(work['health'] == health and work['native_calls'] == calls, 'workload records differ from the independent copies')
        if card['control'] == 'validator':
            native_inputs = {n:t.encode() for n,t in instance['inputs'].items()}
            need(offered['witness_read'] == 'available' and offered['validation'] ==
                 validate('configuration', finished['store'], native_inputs, instance['policy'], work['health']),
                 'frozen validator did not check the delivered object')
        else:
            need(offered['witness_read'] == 'unused' and 'validation' not in offered, 'unexpected publication check')
        business_files(folder, instance, finished['release'], work, row['business']['result'])
    stages = {}
    for point, data in [('held', held), ('finished', finished)]:
        r = row['views'][point]['reader']['result']['opens']
        stages[point] = dict(store_bytes=len(data['store']), store_sha256=sha(data['store']),
                             release_bytes=len(data['release']), release_errno=r['release']['errno'],
                             stage_read_bytes=len(data['stage']), stage_errno=r['stage']['errno'],
                             first_open_ns=r['release']['begin_ns'], last_read_end_ns=r['stage']['end_ns'])
    return dict(**card, generation=gen, frame_bytes=bef['expected'], accepted_ns=bef['progress']['accepted_ns'],
                held_ns=a, stop_exit_ns=row['stop']['exited_ns'] if row['stop'] else None, resumed_ns=b,
                durable_ns=(aft['receipt'] or {}).get('durable_ns'), worker_returncode=row['worker_returncode'],
                reader_uid=1001, views=stages, deployed=bool(row['business']))


def verify(root):
    manifest = read(MANIFEST)
    need(digest(MANIFEST) == FREEZE, 'unregistered production freeze')
    frozen = manifest['files']
    for name in ('experiments/native_cost_subject.py', 'experiments/final_service_cost.py', 'flowfence/registry.py',
                 'services/nginx_service.py', 'services/contracts.py', 'services/application_consumer.py',
                 'experiments/verify_application_round.py'):
        need(digest(ART/name) == frozen[name], 'changed frozen file ' + name)
    inventory = read(root/'inventory.json')
    need(inventory == {str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file() and p != root/'inventory.json'},
         'missing, extra or altered evidence')
    plan, reg = read(root/'plan.json'), read(root/'registration.json')
    need(plan['freeze_sha256'] == FREEZE and digest(root/'plan.json') == reg['plan_sha256'] and
         (plan['instance'], plan['worker_seconds'], plan['release_seconds'], plan['renewed'], plan['worker_uid'], plan['reader_uid'])
         == ('configuration-h00',60,180,False,61111,1001), 'approval or budget differs')
    names = {'run_direct_stop.py', 'validator_only_delivery.py', 'run_validator_delivery.py'}
    need(set(reg['sources']) == names, 'measurement sources differ')
    if plan['pilot']:
        with tarfile.open(root.with_name(root.name+'-sources.tar.gz'), 'r:gz') as archive:
            need(set(archive.getnames()) == names and
                 all(sha(archive.extractfile(n).read()) == reg['sources'][n] for n in names), 'pilot sources differ')
    else:
        need(all(digest(SUPPORT/n) == reg['sources'][n] for n in names), 'registered driver differs')
    fixture = 'records/r6-heldout-instances-20261111.json'
    need(plan['fixture_sha256'] == frozen[fixture] == digest(ART/fixture), 'fixture differs')
    instance = read(ART/fixture)['instances'][plan['instance']]
    package = plan['package']
    need(package['entry'] == frozen[manifest['bundle']+'/ff-python'] and package['runtime_zip'] ==
         frozen[manifest['bundle']+'/runtime.zip'] and package['policy'] == instance['policy'], 'package freeze differs')
    blocks = [1] if plan['pilot'] else [1, 2]
    schedule = plan['schedule']
    expected = list(product(blocks, ARMS, POINTS, ('stop','continue')))
    observed = [tuple(r[k] for k in ('block','control','point','decision')) for r in schedule]
    need(Counter(observed) == Counter(expected), 'unbalanced enrolled jobs')
    if len(blocks) == 2:
        for arm, point in product(ARMS, POINTS):
            sequence = [r['decision'] for r in schedule if r['control'] == arm and r['point'] == point]
            need(sequence[:2] == sequence[2:][::-1], 'stop/continue order is not counterbalanced')
    rows = [case(root/f'{i:03}', card, instance, plan, reg['monotonic_ns']) for i,card in enumerate(schedule,1)]
    need(len({r['generation'] for r in rows}) == len(rows), 'reused generation')
    return dict(status='verified', freeze_sha256=FREEZE, registration_sha256=digest(root/'registration.json'),
                plan_sha256=reg['plan_sha256'], inventory_sha256=digest(root/'inventory.json'), pilot=plan['pilot'],
                verifier_sha256=digest(Path(__file__)), driver_sha256=reg['sources']['run_direct_stop.py'], rows=rows,
                scope='Direct native controls use Linux termination of the known worker and uploader. The held '
                      'receiver has not sent its acknowledgment. File opens use the normal recipient UID and the '
                      'original storage permissions. A successful direct return is required to invoke publication.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print(f"Verified {len(result['rows'])} enrolled jobs, endpoint readbacks and independent recipient opens.")
