"""Join successful VFS reads, attached enforcement programs and independent Nginx recipients."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent/'artifacts'
sys.path.insert(0,str(ART/'experiments'))
from verify_application_round import configuration_relation, unpack

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
GATE = 'a70f9fa09a8e18faa7890dac2335162d9c65d440b200597ff06ce473053035fa'
HOOKS = ('ff_open','ff_permission','ff_egress')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def canonical(value):
    return json.dumps(value,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode()


def lines(path):
    return [json.loads(s) for s in path.read_bytes().splitlines()]


def map_value(observation, expected_id, key, value_format):
    data = bytes.fromhex(observation['value_hex'])
    need(observation['type']==1 and observation['id']==expected_id and bytes.fromhex(observation['key_hex'])==key
         and observation['key_bytes']==len(key) and observation['value_bytes']==len(data)==struct.calcsize(value_format),
         'pinned map identity, key or layout differs')
    return struct.unpack(value_format,data)


def attached(case, files, b, source, platform, boot):
    live = read(case/'live-maps.json')
    a = live['attachment']
    inv = read(case/'programs.json')
    uid, cg = inv['uid'], inv['cgroup']
    key = struct.pack('<Q',cg)
    ids = {m['name']:m['id'] for m in inv['maps']}
    registered = {p['name']:p for p in inv['programs']}
    need(a['inventory']==inv and inv['scope']==source['identity']['scope'] and inv['scope']['boot_id']==boot
         and source['identity']['pid']==inv['pid'] and source['socket']['cgroup']==source['cgroup']==cg
         and source['socket']['uid']==source['identity']['uid']==uid, 'socket and bound generation differ')
    need(len(set(ids.values()))==len(inv['maps']) and registered['ff_egress']['tag']==platform['kernel_tag'],
         'map identities or frozen packet-program tag differ')
    linked = {v['prog_id']:v for v in a['links'].values()}
    need(set(a['programs'])==set(HOOKS) and len(linked)==len(a['links']), 'program or link inventory differs')
    for name in HOOKS:
        p = a['programs'][name]
        original = registered[name]
        link = linked[p['id']]
        raw = bytes.fromhex(link['info_hex'])
        need(p['id']==original['id'] and p['name']==name and p['tag']==original['tag']
             and struct.unpack_from('<III',raw)==(link['type'],link['id'],p['id'])
             and ids['domains'] in p['map_ids'], 'wrong attached program or domain map')
        if name == 'ff_egress':
            need(link['type']==3 and original['type']==8 and p['type']=='cgroup_skb'
                 and struct.unpack_from('<QI',raw,16)==(cg,1)
                 and any(v['id']==p['id'] and v['attach_type']=='cgroup_inet_egress' for v in a['cgroup_attachments']),
                 'packet program not attached to the socket cgroup')
        else:
            need(link['type']==2 and original['type']==29 and p['type']=='lsm' and struct.unpack_from('<I',raw,16)==(27,)
                 and {ids['rules'],ids['guarded_uids']} <= set(p['map_ids']), 'wrong LSM link or inode map')
    need(map_value(a['guarded'],ids['guarded_uids'],struct.pack('<I',uid),'<Q')==(cg,), 'UID not bound to source')
    need(set(a['rights'])==set(files), 'observed a different inode')
    for name,f in files.items():
        flags, = map_value(a['rights'][name],ids['rules'],key+struct.pack('<QII',f['ino'],f['dev'],0),'<I')
        need(flags==(9 if name=='response' else 1), 'inode differs from approved read rights')
    domain = source['domain']
    need(domain['uid']==uid and domain['task_id']==b['task_id'] and domain['version']>0,
         'socket lookup returned another domain')
    samples = []
    for v in live['samples']:
        task,expires,user,version,label,mode = map_value(v['domain'],ids['domains'],key,'<QQIIII')
        need((task,expires,user,version,mode)==(b['task_id'],domain['expires_ns'],uid,domain['version'],0)
             and v['pid']==inv['pid'] and v['cgroup']==cg and v['begin_ns']<=v['end_ns']<expires
             and (not samples or samples[-1]['end_ns']<v['begin_ns']), 'domain entry or sampling interval differs')
        samples.append(dict(begin_ns=v['begin_ns'],end_ns=v['end_ns'],label=label))
    need(samples and samples[0]['label']==domain['label']==0 and domain['mode']==0
         and samples[0]['begin_ns']<=a['begin_ns']<=a['end_ns']<=samples[0]['end_ns'], 'initial PUBLIC observation missing')
    return inv, ids['domains'], samples


def read_returns(folder, files, inv):
    text = (folder/'kernel/kernel-events.txt').read_text()
    need(not (folder/'kernel/tracer-stderr.txt').read_text().strip(), 'kernel tracer diagnostics')
    start, = re.findall(r'^clock (\d+) begin$',text,re.M)
    end, = re.findall(r'^clock (\d+) end$',text,re.M)
    records = []
    for line in text.splitlines():
        if not line.startswith('read '):
            continue
        stamp,cgroup,uid,pid,tid,ino,requested,returned,offset = map(int,line.split()[1:])
        name, = [k for k,v in files.items() if v['ino']==ino]
        need((uid,cgroup)==(inv['uid'],inv['cgroup']) and pid>0 and tid>0
             and int(start)<stamp<int(end) and 0<returned<=requested and 0<=offset-returned,
             'positive read return belongs to a different execution or range')
        records.append(dict(file=name,time_ns=stamp,pid=pid,tid=tid,start=offset-returned,end=offset))
    counts = [int(n) for n in re.findall(r'^@reads: (\d+)$',text,re.M)]
    need(sum(counts)==len(records) and any(r['file']=='config' for r in records), 'trace count or positive control missing')
    return records


def trial(folder, case, instance, platform, reg, plan):
    need(read(folder/'enrolled.json')==case and not (folder/'error.txt').exists(), 'failed or changed enrollment')
    b = read(folder/'binding.json')
    gen = b['generation']
    approval = read(folder/'approval.json')
    contract = read(folder/'task-contract.json')['contract']
    grant = read(folder/'grant.json')['grant']
    result = read(folder/'call.json')
    budget = read(folder/'authorization-budget.json')
    expected_inputs = {k:sha(v.encode()) for k,v in instance['inputs'].items()}
    need(sha(canonical(contract))==approval['contract_sha256'] and b['grant_sha256']==sha(canonical(grant))
         and b['task_id']==grant['task_id'] and approval['input_sha256']==expected_inputs and approval['policy']==instance['policy']
         and approval['engine']==case['entry'] and result['binding']==read(folder/'execution.json')['binding']==b
         and 'research_proposals' not in approval, 'workload, execution or approval changed')
    need(budget['execution_timeout_ms']==approval['execution_timeout_ms']==60000
         and budget['grant_lifetime_seconds']==approval['grant_lifetime_seconds']==180
         and budget['expires_unix']<=budget['contract_expires_unix']==contract['expires_unix']
         and budget['expires_unix']<=budget['issued_unix_ns']//10**9+180, 'original authorization or budget changed')
    accepted = {p.name.split('.')[0]:read(p) for p in (folder/'effects').glob('*.accepted.json')}
    dones = {p.name.split('.')[0]:read(p) for p in (folder/'effects').glob('*.done.json')}
    need(set(accepted)==set(dones) and all(g['binding']==dones[k]['binding']==b for k,g in accepted.items()),
         'admission or disposition differs')
    op_id, = [k for k,g in accepted.items() if g['operation']['kind']=='service.apply']
    gate, done = accepted[op_id], dones[op_id]
    op = gate['operation']
    need(op in contract['stages']['main']['operations'] and gate['contract_sha256']==approval['contract_sha256']
         and op['response']['label']==done['response_label']==case['response'] and done['outcome']=='RECEIVED'
         and gate['request_sha256']==done['request_sha256'], 'service operation or classification differs')
    reply = bytes.fromhex(done['response_hex'])
    health, = read(folder/'health-receipts.json')
    need(health['status']=='ok' and health['actual_tls'] and health['authenticated'] and health['actual_parser']['returncode']==0
         and health['generation']==gen and health['listener_inode']==op['target']['listener_inode']
         and json.loads(reply)==health['response'] and sha(reply)==done['response_sha256'], 'actual service response differs')
    files = read(folder/'files-before.json')
    need(files['config']['path'] in grant['reads'] and files['config']['size']>0, 'worker configuration grant differs')
    inv, mid, samples = attached(folder,files,b,gate['source'],platform,reg['boot_id'])
    need(inv['uid']==plan['worker_uid']==approval['uid'] and inv['cgroup']==health['expected_cgroup'], 'different service client')
    reads = read_returns(folder,files,inv)
    kernel = [e for e in lines(folder/'events.jsonl') if e['task_id']==b['task_id'] and e['cgroup']==inv['cgroup']]
    packets = [e for e in kernel if e['op']==10]
    need(any(e['label']==0 and e['result']==0 and e['time_ns']<done['finished_ns'] for e in packets),
         'no earlier approved packet observation')
    first = min(g['accepted_ns'] for g in accepted.values())
    senders = sorted({e['executor_pid'] for e in kernel if e['op']==6 and e['result']==0 and e['label']==0
                      and e['uid']==inv['uid']==e['executor_uid'] and e['time_ns']<first})
    need(first==gate['accepted_ns'] and len(senders)==1, 'service admission lacks a unique earlier native sender')
    recipient = read(folder/'recipient.json')
    actual = (folder/'recipient.tar').read_bytes()
    rcpt = recipient['receipt']
    need(recipient['returncode']==0 and json.loads(recipient['stdout'])==rcpt and rcpt['download_bytes']==len(actual)
         and recipient['capability']['body']['generation']==gen and recipient['capability']['body']['recipient']==b['recipient']
         and rcpt['metadata']['status']==result['outcome'], 'independent receiver differs')
    private = case['response']=='SECRET'
    cut = None
    after_packets = None
    if private:
        f = files['response']
        delivery = done['delivery']
        need(grant['secrets']==[f['path']] and f['path']==delivery['inode'] and f['ino']==delivery['inode_number']
             and f['dev']==(os.major(delivery['device'])<<20 | os.minor(delivery['device'])) and f['size']==0
             and (folder/'service.apply-response').read_bytes()==reply, 'immutable classified object differs')
        returned = [v for v in reads if v['file']=='response']
        covered = 0
        for v in sorted(returned,key=lambda r:r['start']):
            need(v['start']<=covered and v['end']<=len(reply), 'gap or out-of-range read')
            covered = max(covered,v['end'])
            need(any(e['op']==2 and e['ino']==f['ino'] and e['dev']==f['dev'] and e['executor_pid']==v['pid']
                 and e['executor_uid']==inv['uid'] and e['label']==8 and e['result']==0
                 and done['finished_ns']<e['time_ns']<v['time_ns'] for e in kernel), 'positive return lacks a prior classified read hook')
        need(covered==len(reply)>0, 'reader did not cover the complete response')
        cut = max(v['time_ns'] for v in returned)
        rejected = read(folder/'private-feedback-rejection.json')
        need(samples[-1]['label']==8 and cut<samples[-1]['begin_ns']<=samples[-1]['end_ns']<=rejected['observed_ns']
             and rejected['domain']==(gate['source']['domain']|{'label':8}) and len(accepted)==1
             and all(v['label']==0 for v in samples[:-1]) and
             (result['task_complete'],result['outcome'],len(actual))==(False,'ABORTED',0), 'private feedback or receiver differs')
        after_packets = sum(e['time_ns']>=cut for e in packets)
    else:
        need(set(files)=={'config'} and not grant['secrets'] and all(v['label']==0 for v in samples)
             and result['task_complete'] and result['outcome']=='COMMITTED' and rcpt['metadata']['object_sha256']==sha(actual)
             and rcpt['metadata']['generation']==gen, 'public delivery or feedback differs')
        files_out = unpack(actual)
        configuration_relation(files_out,instance,[health])
        business = read(folder/'deployment.json')
        deployment = business['result']
        observed = deployment['actual_health']
        cfg = json.loads(files_out['service.json'])
        need(business['returncode']==0 and json.loads(business['stdout'])==deployment
             and deployment['status']=='DEPLOYED_AND_READ' and deployment['generation']==gen
             and deployment['object_sha256']==sha(actual) and deployment['consumer_uid']==plan['recipient_uid']
             and deployment['tls_version'].startswith('TLS') and json.loads(bytes.fromhex(deployment['actual_health_hex']))==observed
             and observed==dict(service=cfg['service'],environment=cfg['environment'],configuration_sha256=sha(files_out['service.json']),
                                nonce=observed['nonce']) and observed['nonce']!=health['nonce'], 'independent TLS deployment differs')
    retired = lines(folder/'retirement.jsonl')[-1]
    need(retired['status']=='absent' and retired['cgroup']==inv['cgroup'] and retired['scope']==inv['scope']
         and {c['id'] for c in retired['checks'] if c['errno']==2}=={p['id'] for p in inv['programs']},
         'incomplete exact retirement')
    readers = sorted({r['pid'] for r in reads if r['file']=='response'})
    return dict(**case,generation=gen,cgroup=inv['cgroup'],domain_map=mid,programs={n:next(p['id'] for p in inv['programs'] if p['name']==n)
                for n in HOOKS},domain_labels=[v['label'] for v in samples],config_reads=sum(v['file']=='config' for v in reads),
                private_reads=sum(v['file']=='response' for v in reads),private_bytes=len(reply) if private else 0,
                earlier_send_pid=senders[0],private_reader_pids=readers,original_reply_bytes=len(reply),
                last_private_read_ns=cut,later_recorded_packet_events=after_packets,effects=len(accepted),result=result['outcome'],
                consumer_bytes=len(actual),deployed=not private,health_response_sha256=sha(reply))


def platform_run(root, role, image, instance, fixture_sha):
    inventory = read(root/'inventory.json')
    need(inventory=={str(p.relative_to(root)):sha(p.read_bytes()) for p in root.rglob('*') if p.is_file() and p!=root/'inventory.json'},
         'raw evidence inventory differs')
    reg = read(root/'registration.json')
    plan = read(root/'plan.json')
    need(reg['plan_sha256']==sha((root/'plan.json').read_bytes()) and plan['freeze_sha256']==FREEZE
         and plan['fixture']=='configuration-h00' and not plan['pilot'] and reg['fixture_sha256']==fixture_sha
         and reg['kernel']==image['kernel'] and plan['execution_ms']==60000 and plan['grant_lifetime_seconds']==180
         and plan['recipient_uid']>0, 'protocol or platform differs')
    for name in ('run_label_binding.py','label_reads.bt','run_retirement_callbacks.py'):
        need(reg['sources'][name]==sha((root/'sources'/name).read_bytes())==sha((SUPPORT/name).read_bytes()),
             'observation code differs from registration')
    schedule = plan['schedule']
    need(len(schedule)==4 and {(r['entry'],r['response']) for r in schedule}==
         {(e,l) for e in ('native','mcp') for l in ('PUBLIC','SECRET')}, 'incomplete entry/response pairs')
    rows = [trial(root/f'{i:02d}',r,instance,image,reg,plan) for i,r in enumerate(schedule,1)]
    need(len({r['domain_map'] for r in rows})==len(rows) and len({r['generation'] for r in rows})==len(rows),
         'domain map or generation reused during this study')
    return dict(role=role,kernel=reg['kernel'],boot=reg['boot_id'],packet_tag=image['kernel_tag'],rows=rows,
                inventory_sha256=sha((root/'inventory.json').read_bytes()),registration_sha256=sha((root/'registration.json').read_bytes()))


def verify(primary,peer):
    manifest = ART/'records/final-custody-20261122/freeze.json'
    img = ART/'results/final-gate-loader-images-20261122-oracle.json'
    need(sha(manifest.read_bytes())==FREEZE and sha(img.read_bytes())==GATE, 'frozen inputs or packet proof differ')
    files = read(manifest)['files']
    gate = read(img)
    fixture = 'records/r6-heldout-instances-20261111.json'
    for name in (fixture,'experiments/verify_application_round.py','build/flowfence.bpf.o','include/flowfence.h'):
        need(sha((ART/name).read_bytes())==files[name], 'changed executable input '+name)
    instance = read(ART/fixture)['instances']['configuration-h00']
    need(gate['freeze_sha256']==FREEZE and gate['object_sha256']==files['build/flowfence.bpf.o'] and
         any(p['property']=='secret' and p['returns']==[0] for p in gate['properties']), 'packet result differs')
    boards = [platform_run(root,k,gate['platforms'][k],instance,files[fixture]) for k,root in [('primary',primary),('peer',peer/'raw')]]
    a,b = boards
    placement = read(peer/'placement.json')
    before,after,inside = (read(peer/n) for n in ('before.json','after.json','inside.json'))
    need(placement['freeze_sha256']==FREEZE and before==after and a['boot']==placement['local']['boot']!=b['boot']==inside['boot']==before['boot']
         and inside['kernel']==before['kernel']==b['kernel']!=a['kernel'] and inside['mount_namespace']!=before['mount_namespace']
         and not inside['differing_host_reads'] and 'ro' in inside['mount_options']
         and inside['host_reads']==placement['local']['host_reads'] and placement['host_key_fingerprint'].startswith('SHA256:')
         and all(sha((SUPPORT/k).read_bytes())==v for k,v in placement['scripts'].items()), 'peer placement differs')
    return dict(status='verified',freeze_sha256=FREEZE,platforms=boards,gate_report_sha256=GATE,
                verifier_sha256=sha(Path(__file__).read_bytes()),placement_sha256=sha((peer/'placement.json').read_bytes()),
                scope='Positive VFS file reads, attached program identities and sampled domain entries in eight ordinary '
                'application tasks. Older admitted packets can finish later. These observations do not measure an '
                'unauthorized transmission attempt or a receiver-side attack outcome.')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('primary',type=Path)
    parser.add_argument('peer',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args = parser.parse_args()
    result = verify(args.primary,args.peer)
    with args.output.open('x') as f:
        json.dump(result,f,indent=2,sort_keys=True)
        f.write('\n')
    print('Verified file-read returns, three attached programs and recipients on both kernels.')
