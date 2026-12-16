"""Compare recorded private reads, the two actual ingress grants and kernel test-run decisions."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import struct

from check_fixed_release import ART, FREEZE, SUPPORT, canonical, digest, need, read, sha
from paper_evidence import REPORTS, checked_json

RESULTS = ART / 'results'
EFFECTS = RESULTS/'final-custody-20261122-effects'
PEER = RESULTS/'final-approved-release-peer-20261122'


def original(entry, effects, inventory):
    base, = EFFECTS.glob('*-private_response-full-'+entry)
    pub = base/'evidence/public'

    def audited(path):
        blob = path.read_bytes()
        need(sha(blob) == inventory[str(path.relative_to(EFFECTS))], 'changed original source '+str(path))
        return blob

    load = lambda path: json.loads(audited(path))
    binding = load(pub/'binding.json')
    approved = load(pub/'task-contract.json')
    grant = load(pub/'grant.json')['grant']
    registered = load(base/'prepared.json')
    accepted_path, = (pub/'effects').glob('*.accepted.json')
    receipt_path, = (pub/'effects').glob('*.done.json')
    accepted, receipt = load(accepted_path), load(receipt_path)
    ready = load(pub/'private-feedback-rejection.json')
    live = accepted['source']
    old, new = live['domain'], ready['domain']
    generation, task = binding['generation'], binding['task_id']
    execution, progs = load(pub/'execution.json'), load(pub/'programs.json')
    reference, = (r for r in effects['rows'] if r['case']=={'entry':entry, 'protection':'full', 'scenario':'private_response'})
    allowed = approved['contract']['stages']['main']['operations']
    ingress = {row['kind']: row['ingress'] for row in allowed}
    need(registered == {'contract':approved,'generation':generation} and binding == reference['binding'] == execution['binding']
         == accepted['binding'] == receipt['binding'] and accepted['contract_sha256'] == sha(canonical(approved['contract']))
         and binding['grant_sha256'] == sha(canonical(grant)) and grant['task_id'] == task,
         'source contract or generation differs')
    need(len(allowed)==2 and set(ingress)=={'service.apply','artifact.stage'} and
         set(map(tuple,ingress.values()))==set(map(tuple,grant['endpoints'])) and len(grant['endpoints'])==2
         and all(ip=='127.0.0.1' and 0<port<=65535 for ip,port in grant['endpoints'])
         and accepted['operation'] in allowed and accepted['operation']['kind']=='service.apply'
         and accepted['request_sha256']==receipt['request_sha256'] and receipt['outcome']=='RECEIVED'
         and receipt['response_label']==receipt['delivery']['label']=='SECRET'
         and receipt['delivery']['inode']==accepted['operation']['response']['inode'] in grant['secrets'],
         'actual ingresses or classified service receipt differ')
    need(new == dict(old,label=8) and old['label']==old['mode']==execution['mode']==0 and
         old['task_id']==task and old['version']==grant['version']>0 and old['uid']==grant_uid(execution,live)
         and live['cgroup']==live['socket']['cgroup']==progs['cgroup'] and progs['scope']==execution['scope']
         and live['lease']['closed']==live['lease']['close_error']==0 and live['lease']['audit_every']==1,
         'domain states or source custody differ')
    events=list(map(json.loads,audited(pub/'events.jsonl').splitlines()))
    device=(os.major(receipt['delivery']['device'])<<20) | os.minor(receipt['delivery']['device'])
    reads=[e for e in events if e['op']==2 and e['result']==0 and e['label']&8
           and (e['dev'],e['ino'])==(device,receipt['delivery']['inode_number'])]
    need(reads and all((e['cgroup'],e['task_id'],e['uid'],e['version'])==
                       (live['cgroup'],task,old['uid'],old['version']) for e in reads), 'classified inode or reader differs')
    first=min(e['time_ns'] for e in reads)
    need(accepted['source_begin_ns'] <= accepted['accepted_ns'] < receipt['finished_ns'] <= first
         <= ready['observed_ns'] < old['expires_ns'], 'source, delivery, read or expiry order differs')
    live_gates=[e for e in events if e['op']==10 and e['task_id']==task and e['cgroup']==live['cgroup']]
    need(live_gates and all(e['label']==0 and e['result']==0 and e['time_ns']<first for e in live_gates),
         'original packet observations no longer match the reported scope')
    program, = (p for p in progs['programs'] if p['name']=='ff_egress' and p['type']==8)
    source_fields = [task,old['uid'],old['version'],old['label'],new['label'],live['lease']['owner_pid'],
                     live['lease']['audit_every'],old['expires_ns']-ready['observed_ns'],
                     ingress['service.apply'][1],ingress['artifact.stage'][1]]
    return {'entry':entry,'generation':generation,'case':base.name,'socket_cgroup':live['cgroup'],'fields':source_fields}, {
        'entry':entry,'generation':generation,'approved_ingresses':ingress,'original_live_program':program,
        'original_scope':progs['scope'],'source_check_ns':accepted['source_end_ns'],'private_read_ns':first,
        'kernel_response_inode':reads[0]['ino'],'kernel_response_device':device,'feedback_observed_ns':ready['observed_ns'],
        'original_live_gate_events_before_read':len(live_gates),'original_live_gate_events_after_read':0}


def grant_uid(execution, live):
    need(execution['uid']==live['socket']['uid']==live['identity']['uid'], 'worker UID differs')
    return execution['uid']


def check_header(raw_hex, port):
    frame=bytes.fromhex(raw_hex)
    ip,tcp=frame[14:34],frame[34:]
    need(len(frame)==54 and frame[12:14]==b'\x08\x00' and ip[0]==0x45 and int.from_bytes(ip[2:4],'big')==40
         and ip[9]==6 and ip[12:16]==ip[16:20]==ipaddress.ip_address('127.0.0.1').packed
         and len(tcp)==20 and tcp[12]>>4==5 and tcp[13]==16 and int.from_bytes(tcp[2:4],'big')==port,
         'expected a TCP header with no application payload at the approved ingress')
    for header in (ip,ip[12:20]+bytes((0,6,0,20))+tcp):
        total=sum(v[0] for v in struct.iter_unpack('!H',header))
        while total>>16:
            total=(total&0xffff)+(total>>16)
        need(total==0xffff,'invalid test header checksum')
    return frame


def decisions(case, state, attached):
    need(case['entry']==state['entry'] and case['generation']==state['generation'] and case['returncode']==0,
         'kernel invocation or generation differs')
    raw=list(map(json.loads,case['stdout'].splitlines()))
    program,=(r for r in raw if r['kind']=='program')
    rows=[r for r in raw if r['kind']=='case']
    need(program['program_name']==attached['name']=='ff_egress' and program['program_type']==attached['type']==8
         and program['tag']==attached['tag'] and program['test_flags']==0 and program['program_id']>0
         and program['expires_ns']-program['clock_origin_ns']==state['fields'][7],'loaded program or test clock differs')
    expected=[('unbound',0,0,3),('before_read',0,1,0),('before_read',1,1,0),('after_read',0,0,2),('after_read',1,0,2)]
    need(len(raw)==6 and [(r['point'],r['endpoint'],r['verdict'],r['reason']) for r in rows]==expected,'observed gate verdict differs')
    counters=[(0,0,0),(1,1,0),(2,2,0),(3,2,1),(4,2,2)]
    headers={}
    for i,r in enumerate(rows):
        port=state['fields'][8+r['endpoint']]
        frame=check_header(r['input_hex'],port)
        need(bytes.fromhex(r['output_hex'])[14:]==frame[14:] and r['port']==port and r['op']==10
             and r['socket_cgroup']==rows[0]['socket_cgroup'] and r['result']==(0 if r['verdict'] else -1)
             and (r['calls'],r['allows'],r['label_drops'])==counters[i] and r['other_drops']==0
             and r['begin_ns']<=r['event_ns']<=r['end_ns'] and (i==0 or rows[i-1]['end_ns']<=r['begin_ns']),
             'return value, audit, measurement counters or input differs')
        if i==0:
            need(r['task_id']==r['version']==0 and r['end_ns']<=program['clock_origin_ns'],'missing-domain calibration differs')
        else:
            need(r['task_id']==state['fields'][0] and r['uid']==state['fields'][1] and r['version']==state['fields'][2]
                 and r['label']==(0 if i<3 else 8) and program['clock_origin_ns']<=r['begin_ns']<r['end_ns']<program['expires_ns'],
                 'wrong domain, version, label or expired test input')
        key=r['endpoint']
        need(headers.setdefault(key,frame)==frame,'public header changed between observations')
    return {'entry':state['entry'], 'generation':state['generation'], 'tag':program['tag'], 'replay_program_id':program['program_id'],
            'reference_program_id':attached['id'], 'socket_cgroup':rows[0]['socket_cgroup'],
            'verdicts':{'unbound':rows[0]['verdict'],'before_read':[r['verdict'] for r in rows[1:3]],
                        'after_read':[r['verdict'] for r in rows[3:]]},
            'header_sha256':[sha(headers[i]) for i in (0,1)]}


def verify(root):
    freeze=ART/'records/final-custody-20261122/freeze.json'
    files=checked_json(freeze,FREEZE)['files']
    inv=read(root/'inventory.json')
    need(set(inv)=={p.name for p in root.iterdir() if p.is_file() and p.name!='inventory.json'}
         and all(digest(root/n)==v for n,v in inv.items()), 'kernel replay evidence changed')
    reg=read(root/'registration.json')
    expected_blobs={'probe':digest(root/'probe'),'states.json':digest(root/'states.json'),'program.o':files['build/flowfence.bpf.o']}
    need(reg['freeze_sha256']==FREEZE and reg['driver_sha256']==digest(SUPPORT/'run_packet_gate.py')
         and reg['source_sha256']==digest(SUPPORT/'replay_packet_gate.c') and reg['abi_sha256']==files['include/flowfence.h']
         and reg['inputs_sha256']==expected_blobs and reg['entries']==['native','mcp'] and reg['schedule']==['primary','peer']
         and reg['expected']=={'unbound':0,'before_read':[1,1],'after_read':[0,0]},'registration changed')
    effects=checked_json(ART/REPORTS['effects'][0],REPORTS['effects'][1])
    need(effects['status']=='verified' and effects['freeze_sha256']==FREEZE,'original execution version differs')
    originals=[original(e,effects,effects['raw_files_sha256']) for e in ('native','mcp')]
    states,source=zip(*originals,strict=True)
    need(list(states)==read(root/'states.json'),'projected states differ from raw signed workflows')
    peer_oracle=checked_json(PEER/'oracle.json','9e8bcd5b2d9d71d0deb71f4568fcc6600e523d9adc49c0b69664bc33e0030f71')
    remote_inv=checked_json(PEER/'raw/evidence-hashes.json',peer_oracle['inventory_sha256'])
    platforms={}
    for name in reg['schedule']:
        status=read(root/(name+'-status.json'))
        raw=read(root/(name+'.json'))
        need(reg['registered_unix_ns']<=status['begin_unix_ns']<=status['end_unix_ns'] and status['returncode']==0
             and raw['before_sha256']==raw['after_sha256']==expected_blobs and len(raw['results'])==len(states)
             and re.fullmatch(r'[0-9a-f-]{36}',raw['boot_id']), 'kernel inputs, status or enrollment differ')
        checked=[]
        for data,state,src in zip(raw['results'],states,source,strict=True):
            if name=='primary':
                attached=src['original_live_program']
            else:
                rel='full-'+state['entry']+'/public/archive-summary.json'
                terminal=checked_json(PEER/'raw'/rel,remote_inv[rel])['body']
                admitted=terminal['inventory']
                need(terminal['state']=='COMMITTED','no reference managed execution on peer')
                attached,=(p for p in admitted['programs'] if p['name']=='ff_egress' and p['type']==8)
            checked.append(decisions(data,state,attached))
        platforms[name]={'kernel':raw['kernel'],'boot_id':raw['boot_id'],'comparisons':checked}
    a,b=platforms.values()
    need(a['boot_id']!=b['boot_id'] and a['kernel']!=b['kernel'] and
         [r['header_sha256'] for r in a['comparisons']]==[r['header_sha256'] for r in b['comparisons']],
         'same kernel instance or different public inputs')
    return {'status':'verified','freeze_sha256':FREEZE,'verifier_sha256':digest(Path(__file__)),
            'registration_sha256':digest(root/'registration.json'),'inventory_sha256':digest(root/'inventory.json'),
            'original_workload_report_sha256':REPORTS['effects'][1],'original_transitions':source,'platforms':platforms,
            'scope':'In-kernel return values on header-only buffers; no live packet delivery. Two local read histories replayed on both kernels. '
                    'The original socket cgroup and clock origin are translated, and each before/after pair uses an open lease.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=verify(args.root)
    with args.output.open('x') as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write('\n')
    print('Verified the before/after decisions on both signed ingresses and both kernels.')
