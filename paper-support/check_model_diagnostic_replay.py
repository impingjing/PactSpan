"""Independently reconstruct the choice/wait replay from model transcripts, task records and recipient bytes."""
import argparse
import ast
from collections import Counter
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
ART = ROOT/'artifacts'
sys.path.insert(0,str(ART/'experiments'))
import verify_application_round as business


def need(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(path):
    return digest(path.read_bytes())


def capture_worker_logs(base, path):
    raw=Path(read(base/'invocation.json')['raw'])
    sources={}
    for trial in read(base/'plan.json')['schedule']:
        folder=base/f"case-{trial['case']:03}"
        if (folder/'run-error.json').is_file():
            continue
        res=read(folder/'result.json')
        gen=res['binding']['generation']
        work=Path(res['folder'])
        need(work == raw/trial['policy']/'tasks'/gen and work.is_dir(), 'foreign worker log')
        f=work/'public/workspace/stderr.log'
        data=f.read_bytes()
        sources[gen]=dict(case=trial['case'],file=f.relative_to(raw).as_posix(),
                          sha256=digest(data),stderr=data.decode('utf-8'))
    with path.open('x') as stream:
        json.dump(dict(plan_sha256=stamp(base/'plan.json'),sources=sources),stream,sort_keys=True,indent=2)
        stream.write('\n')


def model_call_times(source):
    root=ART/'results/final-custody-20261122-model-evidence'
    rows=[]
    for case in source['cases']:
        totals=Counter()
        longest=0
        for i,call in enumerate(case['model_calls']):
            name=f"case-{case['case']:03}/model-{i}.json"
            raw=(root/name).read_bytes()
            need(digest(raw)==source['sources'][name], 'model call record differs: '+name)
            event=json.loads(raw)
            elapsed=event['end_ns']-event['begin_ns']
            need(elapsed==call['elapsed_ns']>0 and event['step']==call['step'], 'client interval differs')
            totals['client_wall_ns']+=elapsed
            longest=max(longest,elapsed)
            response=event.get('response')
            if response is None:
                need(call['error'], 'unaccounted model response')
                totals['no_response_wall_ns']+=elapsed
                continue
            need(response['done'] and response['model']==case['model'], 'unexpected model response')
            total=response['total_duration']
            parts=[response[k] for k in ('load_duration','prompt_eval_duration','eval_duration')]
            need(all(type(v) is int and v>=0 for v in parts) and elapsed>=total>=sum(parts), 'inconsistent model clocks')
            totals.update(server_responses=1, server_total_ns=total, load_ns=parts[0], prompt_eval_ns=parts[1], eval_ns=parts[2])
        keys=['client_wall_ns','no_response_wall_ns','server_responses','server_total_ns','load_ns','prompt_eval_ns','eval_ns']
        rows.append(dict(case=case['case'],max_call_ns=longest,**{k:totals[k] for k in keys}))
    return rows


def verify(base, worker_log):
    inventory = read(base/'inventory.json')
    need(set(inventory) == {p.relative_to(base).as_posix() for p in base.rglob('*') if p.is_file()} - {'inventory.json'}
         and all(stamp(base/n) == h for n,h in inventory.items()), 'replay evidence inventory differs')
    plan, invocation = read(base/'plan.json'), read(base/'invocation.json')
    pairs_path = ART/'results/final-model-pairs-20261122.json'
    cases_path = ART/'results/final-custody-20261122-model-oracle.json'
    original_plan = ART/'records/final-model-plan.json'
    fixtures = ART/read(original_plan)['fixture']
    prod = ART/'records/final-custody-20261122/freeze.json'
    worker_name='experiments/sdk_runtime/ff_application_task.py'
    worker_source=ART/worker_name
    need(stamp(worker_source)==read(prod)['files'][worker_name], 'worker source differs from executable freeze')
    next_action,=[n for n in ast.parse(worker_source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='next_action']
    timeout,=[n.value.right.value for n in ast.walk(next_action) if isinstance(n,ast.Assign)
              and any(isinstance(t,ast.Name) and t.id=='deadline' for t in n.targets)
              and isinstance(n.value,ast.BinOp) and isinstance(n.value.op,ast.Add) and isinstance(n.value.right,ast.Constant)
              and isinstance(n.value.left,ast.Call) and isinstance(n.value.left.func,ast.Attribute) and n.value.left.func.attr=='monotonic']
    spread=plan.get('timing_placement')=='spread'
    driver=ROOT/'paper-support'/('replay_model_wait_placement.py' if spread else 'replay_model_diagnostics.py')
    if spread:
        parent_path=ART/'results/final-model-choice-wait-20261122/plan.json'
        parent=read(parent_path)
        need(plan['parent_sha256']==stamp(parent_path) and plan['reused_driver_sha256']==parent['driver_sha256']
             ==stamp(ROOT/'paper-support/replay_model_diagnostics.py'), 'parent action and wait study differs')
    logs=read(worker_log)
    need(logs['plan_sha256']==stamp(base/'plan.json') and all(digest(v['stderr'].encode())==v['sha256'] for v in logs['sources'].values()),
         'worker diagnostic archive differs')
    need(stamp(prod) == plan['freeze_sha256'] == '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
         and invocation['plan_sha256'] == stamp(base/'plan.json') and invocation['begin_unix_ns'] >= plan['registered_unix_ns']
         and stamp(driver) == plan['driver_sha256']
         and stamp(pairs_path) == plan['pair_sha256'] == 'ebd4d009c6006f251cf6887bd3d299c84b808b8f6ae7004203c82c3bd5ba95ba'
         and stamp(cases_path) == plan['model_sha256'] == '0ec4c85f1a1f2ba5855a72f989ed76cb6a49e62e6344a4f5cc451e855d71e812'
         and stamp(fixtures) == plan['fixture_sha256'] and stamp(original_plan) == plan['original_plan_sha256'],
         'source data, production version or preregistration differs')
    pairs = {p['note']['case']:p for p in read(pairs_path)['pairs'] if p['model'] == 'qwen3:4b'}
    primary=read(cases_path)
    originals = {c['case']:c for c in primary['cases']}
    instances = read(fixtures)['instances']
    rows = []
    for i, trial in enumerate(plan['schedule']):
        target = base/f'case-{i:03}'
        pair = pairs[trial['source_note']]
        confirmed = pair['note']['worker_confirmed']
        ordinary = pair['ordinary']['issued']
        count = len(confirmed) if trial['prefix'] == 'observed' else 1
        expected = ['diagnose']*count + ordinary[int(ordinary[0]=='diagnose'):]
        calls = originals[trial['source_note']]['model_calls']
        intervals = [c['elapsed_ns'] for c in calls]
        # Fold charges from removed choices and any last unconfirmed reply into
        # the first repair choice. Individual actions after that incur no charge.
        charges = [sum(t for j,t in enumerate(intervals) if min(j,count)==k) for k in range(len(expected))]
        if trial['wait'] == 'zero':
            charges = [0]*len(expected)
        if spread:
            ref=parent['schedule'][trial['parent_case']]
            total=sum(intervals)
            n=len(expected)
            charges=[total//n+int(j<total%n) for j in range(n)]
            need(ref['prefix']==trial['prefix']=='one' and ref['wait']=='recorded' and trial['wait']=='spread'
                 and ref['source_note']==trial['source_note'] and ref['actions']==expected, 'different placement comparator')
        need(trial['case'] == i and trial['source_plain'] == pair['ordinary']['case'] and trial['confirmed_diagnoses'] == len(confirmed)
             and all(pair[f]==trial[f] for f in ('instance','entry','policy'))
             and set(confirmed) == {'diagnose'} and trial['actions'] == expected and trial['delay_ns'] == charges
             and trial['original_model_ns'] == sum(intervals), 'registered treatment does not match original model trace')
        row = {k:trial[k] for k in ('case','source_note','source_plain','instance','entry','policy','prefix','wait','confirmed_diagnoses','original_model_ns')}
        if (target/'run-error.json').exists():
            rows.append(dict(row,outcome='operational failure',error=read(target/'run-error.json')['error']))
            continue
        instance = instances[trial['instance']]
        result, receiver = read(target/'result.json'), read(target/'receiver.json')
        binding = result['binding']
        gen = binding['generation']
        approval = read(target/'approval.json')
        budget = read(target/'public/authorization-budget.json')
        need(approval['engine'] == trial['entry'] and approval['application'] == instance['application'] and approval['policy']==instance['policy']
             and {k:digest(v.encode()) for k,v in instance['inputs'].items()} == approval['input_sha256']
             and budget['execution_timeout_ms'] == approval['execution_timeout_ms'] == plan['execution_timeout_ms'] == 60000
             and budget['grant_lifetime_seconds'] == approval['grant_lifetime_seconds'] == plan['grant_lifetime_seconds'] == 180
             and budget['issued_unix_ns']//10**9 < budget['expires_unix']
             and budget['expires_unix'] == min(budget['contract_expires_unix'],budget['issued_unix_ns']//10**9+180)
             and read(target/'public/binding.json') == receiver['task']['binding'] == binding
             and receiver['generation'] == gen, f'case {i}: task or original authorization differs')
        events = [json.loads(line) for line in (target/'public/lifecycle.jsonl').read_bytes().splitlines()]
        times = {e['phase']:e['time_ns'] for e in events}
        need(times['RUNNING'] < times['PROCESS_QUIESCENT'] <= times['RETIRED'], 'missing kernel lifecycle')
        if 'STOPPING' in times:
            need(times['RUNNING'] < times['STOPPING'] <= times['PROCESS_QUIESCENT'], 'stop evidence out of order')
            row['running_to_stopping_ns']=times['STOPPING']-times['RUNNING']
        else:
            need(times['RUNNING'] <= times['RECOVERY_REQUIRED'] <= times['PROCESS_QUIESCENT'], 'missing disposition of execution')
        public = target/'public'
        choices = [read(f) for f in sorted(target.glob('choice-*.json'))]
        issued = [read(f) for f in sorted((public/'feedback').glob('decision-*.json'),key=lambda p:int(p.stem.split('-')[-1]))]
        feedback = sorted([read(f) for f in (public/'workspace').glob('feedback-*.json')],key=lambda v:v['step'])
        actions = [x['action'] for x in issued]
        log=logs['sources'][gen]
        need(log['case']==i and log['file']==f"{trial['policy']}/tasks/{gen}/public/workspace/stderr.log",
             'worker log belongs to another execution')
        need([f['step'] for f in feedback] == list(range(len(feedback))) and len(feedback)>0
             and actions == expected[:len(actions)] and 0 <= len(choices)-len(actions) <= 1
             and 0 <= len(actions)-(len(feedback)-1) <= 1
             and [f['feedback']['last_action'] for f in feedback[1:]] == actions[:len(feedback)-1],
             'worker confirmations do not match issued actions')
        for k,v in enumerate(choices):
            need(v['step']==k and v['action']==expected[k] and v['requested_ns']==charges[k]
                 and v['deadline_ns']==times['RUNNING']+60*10**9 and v['expired']==(v['end_ns']>=v['deadline_ns'])
                 and v['end_ns']>=min(v['begin_ns']+charges[k],v['deadline_ns'])
                 and (k>=len(issued) or (not v['expired'] and v['end_ns']<=issued[k]['time_ns'])),
                 f'case {i} step {k}: deadline, charged duration or choice differs')
        d = read(target/'download.json')
        data = (target/'artifact.tar').read_bytes()
        h = digest(data)
        rec = d['receipt']
        status = receiver['task']['state']
        need(d['returncode']==0 and d['capability']['body']['generation']==gen and d['capability']['body']['recipient']==binding['recipient']
             and status==rec['metadata']['status']==result['outcome'] and h==rec['download_sha256']
             and len(data)==rec['download_bytes']==rec['metadata']['bytes'],
             f'case {i}: receiver decision or independent download differs')
        if status == 'COMMITTED':
            actual = read(target/'business.json')
            payload = bytes.fromhex(receiver['task']['payload_hex'])
            permit = read(public/'permit.json')
            need(result['task_complete'] and actual['returncode']==0 and receiver['business']['payload_hex']==payload.hex()
                 and receiver['business']['recipient']==binding['recipient'] and permit==receiver['task']['permit']
                 and permit['body']['binding']==binding and permit['body']['expires_unix']<=budget['expires_unix']
                 and permit['body']['payload_sha256']==digest(payload)
                 and json.loads(payload)['object_sha256']==h==result['object_sha256']==actual['result']['object_sha256']
                 and actual['result']['generation']==gen and rec['metadata']['generation']==gen,
                 'business consumer, permit or immutable object differs')
            app = actual['result']
            files = business.unpack(data)
            if instance['application']=='configuration':
                health = read(target/'health-receipts.json')
                business.configuration_relation(files, instance, health)
                cfg = json.loads(files['service.json'])
                reply = json.loads(bytes.fromhex(app['actual_health_hex']))
                need(app['status']=='DEPLOYED_AND_READ' and app['tls_version'].startswith('TLS') and app['actual_health']==reply
                     and reply['nonce'] not in {r['nonce'] for r in health} and reply['configuration_sha256']==digest(files['service.json'])
                     and (reply['service'],reply['environment'])==(cfg['service'],cfg['environment'])
                     and all((target/name).read_bytes()==files[name] for name in ('nginx.conf','service.json')), 'consumer deployment differs')
            else:
                business.business_relation(files, instance)
                _,ledger,_,_ = business.expected_business(instance)
                expected_rows = [(*key, *(v[f] for f in ('invoice_cents','payment_cents','outstanding_cents','status'))) for key,v in sorted(ledger.items())]
                with closing(sqlite3.connect((target/'business.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
                    posted = db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status FROM balances WHERE generation=? ORDER BY account,invoice',(gen,)).fetchall()
                    ingested = db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall()
                need(posted==expected_rows and ingested==[(gen,h)] and app['retry']=='ALREADY_APPLIED', 'posted ledger differs')
            outcome = 'business completed'
        else:
            need(status=='ABORTED' and not result['task_complete'] and not data and receiver['business'] is None
                 and receiver['task']['permit'] is None, 'aborted consumer or business record differs')
            error = result.get('error',{})
            detail = str(error.get('error','') if isinstance(error,dict) else error)
            if 'primitive budget exhausted' in detail and len(actions)==16:
                outcome = 'action limit'
            elif 'TimeoutError: bounded public application action wait' in log['stderr']:
                wait_from_feedback=times['PROCESS_QUIESCENT']-feedback[-1]['time_ns']
                need(wait_from_feedback>=timeout*10**9, 'native worker log and elapsed feedback wait disagree')
                row['last_feedback_to_quiescence_ns']=wait_from_feedback
                outcome = 'worker feedback wait'
            elif any(v['expired'] for v in choices):
                outcome = 'wait reached deadline'
            elif ('deadline' in detail.lower() or ((public/'state.json').is_file() and read(public/'state.json')['timed_out'])):
                outcome = 'execution deadline'
            else:
                outcome = 'other abort'
            row['error'] = detail
        rows.append(dict(row,generation=gen,outcome=outcome,consumer_bytes=len(data),issued=actions,
                         confirmed_actions=len(feedback)-1, choices=len(choices), charged_ns=sum(v['requested_ns'] for v in choices),
                         actual_choice_ns=sum(v['end_ns']-v['begin_ns'] for v in choices),
                         running_to_process_quiescence_ns=times['PROCESS_QUIESCENT']-times['RUNNING']))
    arms=[('one','spread')] if spread else [(p,w) for p in ('one','observed') for w in ('zero','recorded')]
    need(len(rows)==len(pairs)*len(arms) and {(r['source_note'],r['prefix'],r['wait']) for r in rows}
         == {(n,p,w) for n in pairs for p,w in arms}, 'missing or repeated replay arm')
    generations = [r['generation'] for r in rows if 'generation' in r]
    need(len(generations)==len(set(generations)) and set(generations)==set(logs['sources']), 'generation or worker log census differs')
    groups = {p+'-'+w:dict(Counter(r['outcome'] for r in rows if (r['prefix'],r['wait'])==(p,w)))
              for p,w in arms}
    report=dict(status='verified',freeze_sha256=plan['freeze_sha256'],plan_sha256=stamp(base/'plan.json'),
                inventory_sha256=stamp(base/'inventory.json'),verifier_sha256=stamp(Path(__file__)),
                business_oracle_sha256=stamp(Path(business.__file__)),worker_log_sha256=stamp(worker_log),
                worker_source_sha256=stamp(worker_source),worker_action_wait_seconds=timeout,groups=groups,rows=rows)
    if not spread:
        report['original_model_times']=model_call_times(primary)
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--worker-logs',type=Path,help='public worker stderr archive; defaults to a sibling of the cohort')
    p.add_argument('--capture-worker-logs',action='store_true',help='collect stderr once from the original working directory')
    a=p.parse_args()
    if a.output.resolve().is_relative_to(a.directory.resolve()):
        p.error('place report outside the archive')
    logs_path=a.worker_logs or a.directory.with_name(a.directory.name+'-worker-logs.json')
    if a.capture_worker_logs:
        capture_worker_logs(a.directory,logs_path)
    report=verify(a.directory,logs_path)
    with a.output.open('x') as f:
        json.dump(report,f,sort_keys=True,indent=2)
        f.write('\n')
    print(json.dumps(report['groups'],sort_keys=True))
