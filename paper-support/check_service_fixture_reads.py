"""Match scoped kernel read counters to enrolled files, service health and deployed objects."""
import argparse
from collections import Counter
from itertools import product
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tarfile

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
sys.path.insert(0, str(ART/'experiments'))
from verify_final_service_cost import digest, inspect, need, read, unpack

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
MEMBERS = {'setup':'task/service-test/server.key', 'live':'task/service-test/live/server.key'}


def kernel_window(folder):
    observer = read(folder/'observer.json')
    need(observer['exit_code'] == 0 and not (folder/'tracer-stderr.txt').read_bytes(), 'observer failed or lost events')
    clocks, counters, events = {}, [], []
    for line in (folder/'kernel-events.txt').read_text().splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if fields[0] == 'clock':
            _, when, edge = fields
            need(edge not in clocks, 'duplicate observation boundary')
            clocks[edge] = int(when)
        elif fields[0] == '@events:':
            counters.append(int(fields[1]))
        else:
            kind, ns, live, inode, uid, pid, tid, command, size = fields
            need(kind == 'read' and live in ('0','1') and min(map(int,(pid,tid,inode,size))) > 0, 'invalid kernel record')
            events.append(dict(ns=int(ns), file=('setup','live')[int(live)], inode=int(inode), uid=int(uid),
                               pid=int(pid), tid=int(tid), comm=command, bytes=int(size)))
    need(counters in ([len(events)], [len(events), 0]) and events, 'kernel count and returned records disagree')
    need(set(clocks) == {'begin', 'end'} and observer['launch_ns'] <= clocks['begin'] <= observer['ready_ns']
         < observer['stop_request_ns'] <= clocks['end'] <= observer['reaped_ns'], 'observer clocks disagree')
    need(all(clocks['begin'] < e['ns'] < clocks['end'] for e in events), 'event outside enrolled window')
    return observer, events


def catalog_contents(folder, binding, item, worker, files, recipient):
    body = read(folder/'terminal-summary.json')['body']
    access = read(folder/'audit-access.json')
    need(body['binding'] == binding and access['sha256'] == digest(folder/'audit.tar.gz') == body['audit']['sha256']
         and access['regular'] and Path(access['relative']).name == binding['generation'] + '.tar.gz',
         'catalog archive or execution binding differs')
    with tarfile.open(folder/'audit.tar.gz') as archive:
        approval = json.load(archive.extractfile('task/approval.json'))
        command = json.load(archive.extractfile('task/public/command.json'))
        need(approval['uid'] == worker and approval['engine'] == item['configuration'].split('-')[1]
             and approval['execution_timeout_ms'] == 60000 and approval['grant_lifetime_seconds'] == 180
             and int(command[command.index('--mode') + 1]) == int(item['configuration'].startswith('compact-')),
             'executed identity, mode or budgets differ')
        fingerprints = set()
        for role, member in MEMBERS.items():
            meta = archive.getmember(member)
            need(meta.isfile() and meta.size == files[role]['size'] and meta.mode == files[role]['mode'],
                 'stored member and captured service fixture differ')
            fingerprints.add(body['audit']['members'][member])
    need(len(fingerprints) == 1, 'the two service fixture copies did not have the same recorded digest')
    matches = [name for name,data in recipient.items() if hashlib.sha256(data).hexdigest() in fingerprints]
    return dict(catalog_uid=access['uid'], catalog_mode=access['mode'], service_fixture_members=len(MEMBERS),
                matching_consumer_members=matches)


def inspect_case(folder, item, fixture, seen, registered, template):
    status, _, _ = inspect(folder, item, fixture, seen, FREEZE)
    need(status == 'completed', 'registered workload did not finish')
    outcome = read(folder/'outcome.json')
    metadata = read(folder/'inodes.json')
    scope = read(folder/'scope.json')
    files = metadata['files']
    device = os.major(scope['device']) << 20 | os.minor(scope['device'])
    prefix = f"#define FIXTURE_DIR_DEV {device}\n#define FIXTURE_DIR_INO {scope['inode']}\n"
    need((folder/'probe.bt').read_bytes() == prefix.encode() + template, 'instrumentation scope differs')
    need(set(files) == set(MEMBERS) and all(v['regular'] and v['device'] == scope['device'] for v in files.values())
         and files['setup']['inode'] != files['live']['inode'] and files['setup']['size'] == files['live']['size'] > 0,
         'fixture identities differ')
    observer, events = kernel_window(folder/'observer')
    managed = (folder/'api.json').is_file()
    generation = outcome['generation']
    need(registered < observer['ready_ns'] <= outcome['begin_ns'] < metadata['time_ns'] < outcome['end_ns']
         <= outcome['business']['end_ns'] <= observer['stop_request_ns'], 'coverage of job and consumer differs')
    if managed:
        health = read(folder/'health.json')
        worker = read(folder/'lifecycle.json')[0]['uid']
        need(metadata['service'] == f'service/tasks/{generation}/service-test'
             and outcome['business']['end_ns'] <= outcome['gc_begin_ns'] <= outcome['gc_end_ns'] <= observer['stop_request_ns'],
             'collection outside the enrolled scope')
    else:
        direct = read(folder/'direct.json')
        health, worker = direct['health'], direct['worker_uid']
        need(metadata['service'] == 'client/direct/service-test', 'direct service directory differs')
    business = outcome['business']['result']
    recipient = unpack((folder/'consumer.tar').read_bytes())
    archive = catalog_contents(folder, read(folder/'api.json')['binding'], item, worker, files, recipient) if managed else None
    service = files['live']['uid']
    need(len({worker, service, business['consumer_uid'], 0}) == 4 and files['setup']['uid'] == 0, 'roles overlap')
    need(health and all(r['status'] == 'ok' and r['actual_parser']['returncode'] == 0 and r['service_uid'] == service
         and r['authenticated'] == managed and r['generation'] == (generation if managed else None) for r in health),
         'TLS endpoint or health identity differs')
    need(all(files[e['file']]['inode'] == e['inode'] for e in events), 'kernel read observed a different file')
    tls = [r for r in health if r['actual_tls']]
    need(tls and business['status'] == 'DEPLOYED_AND_READ' and business['tls_version'].startswith('TLS')
         and all(r['service_pid'] != business['actual_process_pid'] for r in tls), 'independent TLS deployment missing')
    receipts = []
    for r in tls:
        window = [e for e in events if r['begin_ns'] <= e['ns'] <= r['end_ns'] and e['file'] == 'live'
                  and e['comm'] == 'nginx' and e['uid'] == service]
        receipts.append(dict(operation=r['operation'], begin_ns=r['begin_ns'], end_ns=r['end_ns'], server_pid=r['service_pid'],
                             nginx_reads=len(window), master_reads=sum(e['pid']==r['service_pid'] for e in window)))
    for e in events:
        if e['uid'] == worker:
            e['role'] = 'worker'
        elif e['uid'] == service and e['comm'] == 'nginx':
            e['role'] = 'service'
        elif managed and e['uid'] == 0 and outcome['gc_begin_ns'] <= e['ns'] <= outcome['gc_end_ns']:
            e['role'] = 'collection'
        elif e['uid'] == 0 and e['file'] == 'setup' and e['ns'] < min(r['begin_ns'] for r in health):
            e['role'] = 'provisioning'
        else:
            e['role'] = 'other'
    return dict(instance=item['instance'], configuration=item['configuration'], generation=generation, managed=managed,
                worker_uid=worker, service_uid=service, consumer_uid=business['consumer_uid'], object_sha256=digest(folder/'consumer.tar'),
                consumer_members=sorted(recipient), consumer_outcome=business['status'], archive=archive, reads=events,
                reads_by_role=dict(Counter(e['role'] for e in events)), tls_receipts=receipts)


def verify(root):
    inventory = read(root/'evidence-hashes.json')
    actual = {str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file() and p != root/'evidence-hashes.json'}
    need(inventory == actual, 'raw evidence inventory changed')
    manifest = ART/'records/final-custody-20261122/freeze.json'
    plan, registered = read(root/'plan.json'), read(root/'registration.json')
    need(digest(manifest) == plan['freeze_sha256'] == FREEZE and not plan['pilot']
         and digest(root/'plan.json') == registered['plan_sha256'], 'freeze or registration differs')
    for key, name, copy in [('driver','run_service_fixture_reads.py','driver.py'), ('sensor','service_fixture_reads.bt','service_fixture_reads.bt')]:
        need(registered[key+'_sha256'] == digest(root/copy) == digest(SUPPORT/name), 'measurement tool changed')
    need(registered['observer_helper_sha256'] == digest(SUPPORT/'run_retirement_callbacks.py'), 'observer helper changed')
    fixture = ART/'records/r6-heldout-instances-20261111.json'
    frozen = read(manifest)['files']
    need(digest(fixture) == plan['fixture_sha256'] == frozen[str(fixture.relative_to(ART))], 'business inputs differ')
    for name in ('experiments/verify_final_service_cost.py','experiments/verify_application_round.py','experiments/final_service_cost.py',
                 'experiments/native_cost_subject.py','services/collection.py','services/nginx_service.py','services/application_consumer.py'):
        need(digest(ART/name) == frozen[name], 'subject or business verifier changed')
    expected = set(product(('configuration-h00','configuration-h01'), ('host-native','admission-native',
        'full-native-async','full-mcp-async','compact-native-async','compact-mcp-async')))
    cards = plan['schedule']
    need(len(cards) == len(expected) and {(c['instance'],c['configuration']) for c in cards} == expected
         and all(c['temperature'] == 'warm' and c['block'] == 1 for c in cards), 'incomplete enrollment')
    need(stat.S_IMODE(root.stat().st_mode) & 0o077 == 0, 'experiment with restricted audit copies is accessible to other roles')
    seen = set()
    data, template = read(fixture)['instances'], (root/'service_fixture_reads.bt').read_bytes()
    rows = [inspect_case(root/f'{i:04}', c, data[c['instance']], seen, registered['time_ns'], template)
            for i,c in enumerate(cards,1)]
    return dict(status='verified', freeze_sha256=FREEZE, verifier_sha256=digest(Path(__file__)),
                registration_sha256=digest(root/'registration.json'), inventory_sha256=digest(root/'evidence-hashes.json'),
                driver_sha256=registered['driver_sha256'], sensor_sha256=registered['sensor_sha256'],
                scope=plan['observation'], kernel=registered['kernel'], cases=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.root.resolve())
    with args.output.open('x') as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write('\n')
    print(f"Verified {len(result['cases'])} deployed Nginx configurations")
