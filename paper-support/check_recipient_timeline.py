"""Reconstruct authorized client reads from both ends of the connection and the receiver's original records."""
import argparse
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sys
import tarfile

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent/'artifacts'
sys.path.insert(0,str(ART/'experiments'))
from verify_application_round import configuration_relation, unpack
from verify_final_service_cost import digest, need, read

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()


def inspect_task(folder, card, client_uid):
    prepared, binding = (read(folder/name) for name in ('prepared.json','registered-binding.json'))
    contract = prepared['contract']['contract']
    contract_sha = sha(canonical(contract))
    result, recovery, collection = (read(folder/name) for name in ('execution-result.json','recovery.json','collection.json'))
    summary = read(folder/'terminal-summary.json')['body']
    expected = 'COMMITTED' if card['decision']=='complete' else 'ABORTED'
    generation = binding['generation']
    need(prepared['generation']==generation==result['binding']['generation']==collection['result']['generation']
         and binding==summary['binding']==result['binding']
         and summary['state']==result['outcome']==recovery['result']['result']==expected
         and result['task_complete']==(expected=='COMMITTED') and recovery['result']['recovery_complete']
         and collection['result']['status']=='COLLECTED' and collection['result']['state']==expected
         and summary['audit']['fully_read_back'] and summary['audit']['sha256']==digest(folder/'audit.tar.gz')
         ==collection['result']['audit_sha256'], 'execution, collection or receiver decision differs')
    with tarfile.open(folder/'audit.tar.gz') as tar:
        def member(name):
            data = tar.extractfile('task/'+name).read()
            need(sha(data)==summary['audit']['members']['task/'+name], 'archived observation differs: '+name)
            return data
        def obj(name):
            return json.loads(member(name))
        need(obj('public/task-contract.json')==prepared['contract'] and obj('public/binding.json')==binding,
             'registered contract and archived execution differ')
        approval, derivation, command = obj('approval.json'), obj('public/derivation.json')['body'], obj('public/command.json')
        need(derivation['generation']==generation and derivation['contract_sha256']==approval['contract_sha256']==contract_sha
             and derivation['grant_sha256']==binding['grant_sha256'] and derivation['recipient']==binding['recipient']
             and approval['engine']==card['entry'] and approval['application']=='configuration'
             and approval['execution_timeout_ms']==60000 and approval['grant_lifetime_seconds']==180
             and command[command.index('--mode')+1]==('0' if card['protection']=='full' else '1')
             and command[command.index('--retirement')+1]==result['retirement']=='sync', 'budget, execution entry or enforcement differs')
        records = []
        for name in tar.getnames():
            if name.startswith('task/public/effects/') and name.endswith('.accepted.json'):
                gate = obj(name.removeprefix('task/'))
                if gate['operation']['kind']=='artifact.stage':
                    records.append((gate,obj(name.removeprefix('task/').removesuffix('.accepted.json')+'.done.json')))
        (gate,done), = records
        wire = member('received/object.bin')
        receipt = obj('received/authenticated-receipt.json')
        need(gate['binding']==done['binding']==binding and gate['contract_sha256']==contract_sha and receipt['authenticated']
             and receipt['generation']==generation and gate['target_listener_inode']==receipt['listener_inode']
             and gate['request_sha256']==done['request_sha256']==receipt['sha256']==sha(wire)
             and len(wire)==receipt['bytes']>0 and done['outcome']=='RECEIVED'
             and gate['accepted_ns']<=done['transport_begin_ns']<=receipt['durable_ns']<=done['finished_ns'],
             'accepted operation, durable bytes or completed request differs')
        files = unpack(wire)
        inputs = {n:member('inputs/'+n) for n in approval['input_sha256']}
        need(all(sha(raw)==approval['input_sha256'][n] for n,raw in inputs.items()), 'approved input changed')
        fixture = {'inputs':{n:v.decode() for n,v in inputs.items()},'policy':approval['policy']}
        health = obj('health-receipts.json')
        configuration_relation(files,fixture,health)
    sql = summary['transitions']
    need(all(r[1]==generation for r in sql) and sql[0][2:4]==['register','OPEN'], 'receiver journal differs')
    terminal_db_ns = min(r[4] for r in sql if r[2:4]==(['commit','COMMITTED'] if expected=='COMMITTED' else ['abort','ABORTED']))
    clocks = dict(registered_ns=sql[0][4], accepted_ns=gate['accepted_ns'], durable_ns=receipt['durable_ns'],
                  settled_ns=done['finished_ns'], terminal_recorded_ns=terminal_db_ns, recovery_start_ns=recovery['begin_ns'],
                  recovery_end_ns=recovery['end_ns'], collection_start_ns=collection['begin_ns'], collected_ns=collection['end_ns'])
    if expected=='ABORTED':
        cancel = read(folder/'cancel.json')
        need(cancel['gate']==gate and cancel['result']['admission_closed'] and cancel['result']['contract_sha256']==contract_sha
             and cancel['result']['stages']['main']['generation']==generation and cancel['result']['stages']['main']['result']==expected
             and gate['accepted_ns']<terminal_db_ns<=cancel['finished_ns']<receipt['durable_ns'] and summary['permit'] is None
             and not any(r[3]=='COMMITTED' for r in sql), 'operator cancellation, terminal receipt or staging window differs')
        clocks['cancel_return_ns'] = cancel['finished_ns']
        need(not (folder/'deployment.json').exists(), 'aborted job has an unexplained deployment')
    else:
        issued = summary['permit']['body']['terminal']['issued_ns']
        need(result['contract_sha256']==contract_sha and done['finished_ns']<=issued<=terminal_db_ns
             and not (folder/'cancel.json').exists(), 'normal issuance ordering differs')
        clocks['issued_ns'] = issued
        business = read(folder/'deployment.json')['result']
        observed = business['actual_health']
        need(business['generation']==generation and business['object_sha256']==sha(wire) and business['status']=='DEPLOYED_AND_READ'
             and business['consumer_uid']==client_uid and business['tls_version'].startswith('TLS')
             and business['configuration_sha256']==observed['configuration_sha256']==sha(files['service.json'])
             and business['nginx_configuration_sha256']==sha(files['nginx.conf'])
             and all(h['nonce']!=observed['nonce'] and h['service_pid']!=business['actual_process_pid'] for h in health),
             'independent TLS deployment differs')
    return binding,contract,expected,clocks,wire


def inspect_reads(folder, binding, contract, expected, clocks, wire, plan):
    client = folder/'customer'
    identity, processes = read(client/'identity.json'),read(folder/'processes.json')
    need(identity['uid']==identity['euid']==identity['gid']==plan['recipient_uid'] and not identity['groups']
         and identity['pid']==processes['subscriber']!=processes['producer'] and processes['producer_exit']==processes['subscriber_exit']==0
         and not (folder/'subscriber-stderr.txt').read_bytes(), 'reader OS identity or process exit differs')
    request = read(folder/'subscription.json')
    cap=request['capability']
    need(cap['body']['generation']==binding['generation'] and cap['body']['recipient']==binding['recipient']
         and cap['body']['object_sha256'] is None and cap['body']['expires_unix']<=contract['expires_unix']
         and request['endpoint'][0]=='127.0.0.1', 'subscription scope differs')
    reads = [json.loads(s) for s in (client/'reads.jsonl').read_bytes().splitlines()]
    events = read(folder/'endpoint-events.json')
    need(len(reads)==len(events)>1 and [i for i,r in enumerate(reads) if r['final']]==[len(reads)-1],
         'incomplete subscription or receiver event sequence')
    delivered, empty = sha(wire),sha(b'')
    stream = []
    for r,event in zip(reads,events,strict=True):
        need('error' not in r and json.loads(bytes.fromhex(event['request_hex']))==cap and event['peer'][0]=='127.0.0.1',
             'failed read or changed capability')
        reply = r['receipt']
        metadata = reply['metadata']
        status = metadata['status']
        need(status in ('PENDING',expected) and event['metadata']==metadata and r['scheduled_ns']<=reply['begin_ns']
             <=event['begin_ns']<=event['end_ns']<=reply['end_ns'] and clocks['registered_ns']<reply['begin_ns'],
             'response, clocks or business state differs')
        fp = r['object_sha256']
        need(fp==reply['download_sha256']==event['served_sha256']==(delivered if status=='COMMITTED' else empty)
             and metadata['bytes']==r['bytes']==reply['download_bytes']==(len(wire) if status=='COMMITTED' else 0),
             'client and service disagree on actual bytes')
        if status=='COMMITTED':
            need(metadata['generation']==binding['generation'] and metadata['recipient']==binding['recipient']
                 and metadata['object_sha256']==delivered, 'committed download binding differs')
        stream.append((reply['begin_ns'],reply['end_ns'],status))
    objects = {p.name:p.read_bytes() for p in (client/'objects').iterdir()}
    need(objects==({empty:b'',delivered:wire} if expected=='COMMITTED' else {empty:b''})
         and (client/'latest.tar').read_bytes()==objects[reads[-1]['object_sha256']], 'retained client bytes differ')
    need(all(a[1]<=b[0] for a,b in zip(stream,stream[1:])) and stream[0][2]=='PENDING' and stream[-1][2]==expected
         and stream[-1][0]>=clocks['collected_ns'], 'overlapping reads or missing initial/final observation')
    grid = [r['scheduled_ns'] for r in reads[:-1]]
    need(all(b>a and (b-a)%plan['period_ns']==0 for a,b in zip(grid,grid[1:])), 'polling grid changed')
    first = next(i for i,p in enumerate(stream) if p[2]==expected)
    need(all(p[2]==expected for p in stream[first:]), 'observed terminal decision regressed')
    def inside(left,right):
        return [i for i,(begin,end,_) in enumerate(stream) if left<begin<=end<right]
    during = inside(clocks['accepted_ns'],clocks['settled_ns'])
    after_cancel = inside(clocks['cancel_return_ns'],clocks['durable_ns']) if expected=='ABORTED' else []
    pending_stored = inside(clocks['durable_ns'],clocks['issued_ns']) if expected=='COMMITTED' else []
    need(all(stream[i][2]=='PENDING' for i in pending_stored) and all(stream[i][2]=='ABORTED' for i in after_cancel)
         and stream[first][1]>=clocks['terminal_recorded_ns'], 'observable delivery preceded its decision')
    if expected=='ABORTED':
        need(all(status=='ABORTED' for begin,_,status in stream if begin>clocks['cancel_return_ns']),
             'a later read did not observe ordinary cancellation')
    return dict(reads=len(stream), pending=first, terminal=len(stream)-first, enrolled_credential_count=1,
                returned_bytes_after_collection=reads[-1]['bytes'], object_sha256=delivered,
                first_terminal_begin_ns=stream[first][0], first_terminal_end_ns=stream[first][1],
                final_read_begin_ns=stream[-1][0], strictly_inside_accepted_to_settled=during,
                strictly_after_cancel_before_durable=after_cancel, strictly_after_durable_before_issue=pending_stored,
                subscriber_uid=identity['uid'])


def verify(root):
    inventory = read(root/'evidence-hashes.json')
    actual = {str(p.relative_to(root)):digest(p) for p in root.rglob('*') if p.is_file() and p!=root/'evidence-hashes.json'}
    need(actual==inventory, 'original readback inventory changed')
    plan, reg = read(root/'plan.json'), read(root/'registration.json')
    manifest = ART/'records/final-custody-20261122/freeze.json'
    need(digest(manifest)==reg['freeze_sha256']==plan['freeze_sha256']==FREEZE and digest(root/'plan.json')==reg['plan_sha256']
         and digest(root/'driver.py')==reg['driver_sha256']==digest(SUPPORT/'run_recipient_timeline.py'), 'registration differs')
    frozen=read(manifest)['files']
    for name in ('experiments/effect_round.py','experiments/public_protocol_round.py','services/execution.py',
                 'services/results.py','services/consumer.py','services/collection.py','services/application_consumer.py',
                 'services/effect_broker.py','experiments/verify_application_round.py','build/ff-run','build/flowfence.bpf.o'):
        need(digest(ART/name)==frozen[name], 'frozen source or kernel subject changed')
    need(plan['workload_source_sha256']==frozen['experiments/effect_round.py'] and plan['budget_ms']==60000 and plan['grant_seconds']==180
         and plan['period_ns']==25_000_000 and plan['recipient_uid']==1001,'registered business or cadence differs')
    cards=plan['cards']
    arms = [tuple(c[k] for k in ('block','protection','entry','decision')) for c in cards]
    required = [(0,'full','native','complete'),(0,'static','mcp','cancel')] if plan['pilot'] else list(
        product((1,2),('full','static'),('native','mcp'),('complete','cancel')))
    need(Counter(arms)==Counter(required),'missing or repeated enrolled case')
    rows=[]
    for i,card in enumerate(cards,1):
        folder=root/f'{i:04}'
        need(read(folder/'enrolled.json')==card, 'case enrollment changed')
        binding,contract,state,clocks,wire=inspect_task(folder,card,plan['recipient_uid'])
        seen=inspect_reads(folder,binding,contract,state,clocks,wire,plan)
        need(clocks['registered_ns']>reg['monotonic_ns'],'registration followed execution')
        rows.append(card|seen|dict(case=folder.name,generation=binding['generation'],clocks=clocks,state=state,stored_bytes=len(wire)))
    need(len({r['generation'] for r in rows})==len(rows),'shared generation across cases')
    return dict(status='verified', freeze_sha256=FREEZE, pilot=plan['pilot'], verifier_sha256=digest(Path(__file__)),
                registration_sha256=digest(root/'registration.json'), plan_sha256=reg['plan_sha256'],
                driver_sha256=reg['driver_sha256'], inventory_sha256=digest(root/'evidence-hashes.json'), period_ns=plan['period_ns'],
                kernel=reg['kernel'], scope=plan['rule'], rows=rows)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=verify(args.root.resolve())
    with args.output.open('x') as stream:
        json.dump(result,stream,sort_keys=True,indent=2)
        stream.write('\n')
    print(f"Verified {len(result['rows'])} subscriptions and {sum(r['reads'] for r in result['rows'])} client/endpoint pairs")
