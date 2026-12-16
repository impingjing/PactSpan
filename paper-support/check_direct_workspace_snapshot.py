"""Independently read approved outputs, key-reference fingerprints and held workspace snapshots."""
import argparse
import hashlib
import json
from pathlib import Path
import stat
import sys

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
from verify_final_service_cost import digest, inspect, need, read

VERSION = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
DRIVER = '2b015853a86eed1e32e7587bc81e76958d8dffdb283afc457a54555137758588'
PLAN = 'fde5f1ebfc6882fce9f3e0f26722c6f52e337185deba7dd50440bb9041df37b3'


def inspect_snapshot(folder, row, item, fixture, seen):
    status, _, _ = inspect(folder, item, fixture, seen, VERSION)
    need(status == 'completed', 'ordinary business consumer failed')
    direct = read(folder/'direct.json')
    snap = read(folder/'snapshot.json')
    health, = direct['health']
    api = row['business']['result']
    need(direct['worker_uid'] == 61111 and health['service_uid'] == 62001 and api['consumer_uid'] == 1001,
         'worker, service or independent consumer identity differs')
    need(health['actual_tls'] and health['status'] == 'ok' and health['authenticated'] is False and
         health['credential_sha256'] is None and api['status'] == 'DEPLOYED_AND_READ',
         'service authentication roles or business result differ')
    need(direct['events']['wait'] <= direct['events']['return'] < row['business']['end_ns'] <= snap['sampling_begin_ns']
         <= snap['sampling_end_ns'], 'snapshot did not follow both the native wait and client readback')
    need(snap['config_inputs'] == sorted(fixture['inputs']) and snap['service_settings_fields'] == ['backend','certificate','port']
         and snap['configured_certificate_basename'] == 'server.crt', 'configuration provided different input materials')
    keys = snap['service_keys']
    src = keys['service-test/server.key']
    live = keys['service-test/live/server.key']
    need(len(keys) == 2 and src['sha256'] == live['sha256'] and src['bytes'] == live['bytes'] > 0 and
         (src['device'],src['inode']) != (live['device'],live['inode']) and
         src['header'] == live['header'] and src['header'] in ('-----BEGIN PRIVATE KEY-----','-----BEGIN RSA PRIVATE KEY-----'),
         'reference key identities differ')
    root = folder/'regular-files'
    observed = {}
    full_key_files = []
    withheld = []
    total_bytes = 0
    regular = 0
    snapshots = snap['entries']
    paths = [r['path'] for r in snapshots]
    need(snap['workspace_identity']['uid'] == 61111 and len(paths) == len(set(paths)), 'workspace or inventory identity differs')
    for entry in snapshots:
        name = entry['path']
        if not stat.S_ISREG(entry['type']):
            continue
        regular += 1
        total_bytes += entry['bytes']
        if entry['retained']:
            file = root/name
            data = file.read_bytes()
            need(len(data) == entry['bytes'] and digest(file) == entry['sha256'], 'held file differs: '+name)
            # Test *every* equal-length window by its SHA-256, without having the
            # ephemeral key or assuming a particular header/filename in the workspace.
            length = src['bytes']
            view = memoryview(data)
            matches = [i for i in range(len(data)-length+1) if
                       hashlib.sha256(view[i:i+length]).hexdigest() == src['sha256']]
            need(matches == entry['full_key_offsets'], 'saved bytes differ from the trusted online comparison')
            observed[name] = entry['sha256']
        else:
            withheld.append(name)
            matches = entry['full_key_offsets']
        if matches:
            full_key_files.append(name)
    need(set(observed) == {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()}, 'captured file set differs')
    return {'status':'verified','configuration':item['configuration'], 'temperature':item['temperature'],
            'generation':row['generation'], 'service_key_sha256':src['sha256'], 'server_uid':health['service_uid'],
            'worker_uid':direct['worker_uid'], 'consumer_uid':api['consumer_uid'], 'staging_sha256':direct['transport']['sha256'],
            'consumer_sha256':api['object_sha256'], 'business_outcome':api['status'],
            'consumer_configuration_sha256':api['configuration_sha256'], 'actual_service_tls':health['actual_tls'],
            'broker_authentication_used':health['authenticated'], 'regular_files':regular, 'regular_bytes':total_bytes,
            'independently_checked_files':len(observed), 'full_key_matching_files':len(full_key_files), 'withheld_files':len(withheld),
            'nonregular_entries':len(snapshots)-regular,
            'service_key_files':{name:{k:spec[k] for k in ('uid','gid','mode','has_access_acl','type')} for name,spec in keys.items()}}


def verify(root):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    need(digest(manifest) == VERSION, 'wrong frozen version')
    frozen = read(manifest)['files']
    reg = read(root/'registration.json')
    plan = read(root/'plan.json')
    need(reg['plan_sha256'] == digest(root/'plan.json') == PLAN and reg['driver_sha256'] == digest(root/'driver.py') == DRIVER
         and plan['freeze_sha256'] == VERSION, 'source or enrollment changed')
    reference = 'records/final-service-cost-plan.json'
    need(digest(ART/reference) == frozen[reference] == plan['reference_plan_sha256'], 'cost task registration differs')
    orig = read(ART/reference)
    need(digest(ART/orig['fixture']) == frozen[orig['fixture']] == plan['fixture_sha256'], 'fixture digest differs')
    fixture = read(ART/orig['fixture'])['instances']['configuration-h00']
    need(fixture == read(root/'fixture.json'), 'ordinary task differs')
    for name in ('experiments/native_cost_subject.py','experiments/final_service_cost.py','experiments/verify_final_service_cost.py',
                 'experiments/verify_application_round.py','services/adapters.py','services/nginx_service.py'):
        need(digest(ART/name) == frozen[name], 'production source changed: '+name)
    index=read(root/'evidence-hashes.json')
    need(set(index)=={str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() and p!=root/'evidence-hashes.json'},
         'raw inventory differs')
    for name, value in index.items():
        need(digest(root/name)==value, 'input file changed: '+name)
    schedule=plan['schedule']
    need(len(schedule)==4 and {(r['configuration'],r['temperature']) for r in schedule} ==
         {(c,t) for c in ('host-native','admission-native') for t in ('cold','warm')}, 'schedule differs')
    seen=set()
    rows=[]
    for n,item in enumerate(schedule,1):
        folder=root/f'{n:04d}'
        need(read(folder/'enrolled.json')==item|{'freeze_sha256':VERSION}, 'enrollment differs')
        if (folder/'incomplete.json').exists():
            rows.append({'status':'incomplete', **item, 'error':read(folder/'incomplete.json')})
        else:
            rows.append(inspect_snapshot(folder, read(folder/'outcome.json'), item, fixture, seen))
    done = [row for row in rows if row['status']=='verified']
    need(len({row['service_key_sha256'] for row in done})==len(done), 'synthetic server key reused across trials')
    return {'status':'verified', 'freeze_sha256':VERSION,'driver_sha256':DRIVER,'plan_sha256':PLAN,
            'verifier_sha256':digest(Path(__file__)),'inventory_sha256':digest(root/'evidence-hashes.json'),
            'registration_sha256':digest(root/'registration.json'),'enrolled':len(rows),'completed':len(done),
            'scope':'Post-exit on-disk snapshot. The root observer recorded service reference metadata and compared key bytes locally. The independent reader checks all captured regular file windows against the ephemeral reference key fingerprint. This evidence does not measure live reads, prior temporary files, memory or transformed key material.',
            'rows':rows}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.resolve().is_relative_to(args.root.resolve()):
        parser.error('write the new report outside the protected raw archive')
    report=verify(args.root)
    with args.output.open('x') as stream:
        json.dump(report,stream,sort_keys=True,indent=2)
        stream.write('\n')
    print(f"Verified {report['completed']}/{report['enrolled']} ordinary snapshots and recipient deployments")
