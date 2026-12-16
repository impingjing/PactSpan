"""Reconcile public planner proposals, worker observations and recipient outcomes."""
import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import random
import sqlite3
import shutil

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT/'artifacts/records/final-model-plan.json'
FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'


def disposition(row, calls, actions, blocked, business_complete, worker_clock):
    if business_complete:
        return 'business completed', None
    result=row.get('result',{})
    failure=result.get('error') or {}
    detail=failure.get('error') if isinstance(failure,dict) else str(failure)
    detail=detail or row.get('error') or ''
    message=detail.lower()
    if 'application primitive budget exhausted' in message:
        assert len(actions)==16
        return 'native action limit',detail
    if 'publish still lacks fresh verification' in message:
        assert blocked
        return 'publish without fresh verification',detail
    errors=[call['error'] for call in calls if call.get('error')]
    for error in reversed(errors):
        text=error.lower()
        if 'execution deadline reached before model call' in text:
            return 'execution deadline before model call',error
        if any(s in text for s in ('timeouterror','timed out','model returned after execution deadline')):
            return 'model call timeout',error
        if any(s in text for s in ('jsondecodeerror','unterminated string','expecting value','expecting delimiter')):
            return 'model response parse failure',error
    if 'authorization expired' in message:
        return 'authorization expired',detail
    if worker_clock and worker_clock['timed_out']:
        return 'execution timeout',detail
    if any(s in message for s in ('deadline','timeouterror','timed out')):
        return 'execution timeout',detail
    if errors:
        return 'model response error',errors[-1]
    if result.get('task_complete'):
        return 'consumer failure',row.get('business',row.get('consumer',{})).get('stderr') or detail
    if any(s in message for s in ('bounded application plan','expanded available method surface','unsupported public error branch')):
        return 'model proposal rejected',detail
    return ('application did not complete' if result else 'driver failure'),detail


def verify(run):
    inventory={}
    def read(path, binary=False):
        data=path.read_bytes()
        inventory[str(path.relative_to(run))]=hashlib.sha256(data).hexdigest()
        return data if binary else json.loads(data)
    plan=json.loads(PLAN.read_bytes())
    env=read(run/'environment.json')
    assert not env['pilot'] and env['freeze_sha256']==FREEZE and env['plan']==plan
    assert all(env['models'][k]==v for k,v in plan['models'].items())
    rng=random.Random(plan['seed'])
    schedule=[]
    for model in plan['models']:
        block=list(itertools.product(plan['instances'],plan['entries'],plan['policies'],plan['conditions']))
        rng.shuffle(block)
        schedule.extend([[model,*case] for case in block])
    assert schedule==read(run/'schedule.json')
    cases=[]
    for i,(model,instance,entry,policy,note) in enumerate(schedule):
        target=run/f'case-{i:03}'
        row=read(target/'observation.json')
        assert [row[k] for k in ('model','instance','entry','policy','condition')]==schedule[i]
        assert row['freeze_sha256']==FREEZE
        calls=[]; example=None
        request_files=sorted(target.glob('request-*.json'),key=lambda p:int(p.stem.split('-')[1]))
        for j,p in enumerate(request_files):
            initial=read(p);prompt=initial['request'];public=json.loads(prompt['messages'][-1]['content'])
            assert public['note']==plan['conditions'][note] and prompt['model']==model and public['application']==instance.split('-')[0]
            calls.append({'step':initial['step'],'ended':False})
            reply=target/f'model-{j}.json'
            if reply.exists():
                value=read(reply)
                assert value['request']==prompt and initial['begin_ns']==value['begin_ns']<=value['end_ns']
                calls[-1].update(ended=True,elapsed_ns=value['end_ns']-value['begin_ns'],error=value.get('error'))
                if 'proposal' in value:
                    decoded=json.loads(value['response']['message']['content'])
                    assert decoded==value['proposal']
                    if j==0:
                        example=decoded
        observed=False;done=False;bytes_read=None;actual=[];rc=None;blocked=[];worker_clock=None
        if 'result' in row:
            result=row['result']
            generation=result['binding']['generation']
            assert Path(result['folder']).name==generation
            phase=run/policy/'tasks'/generation/'public'
            assert phase.resolve().is_relative_to(run.resolve())
            binding=read(phase/'binding.json')
            assert binding==result['binding']
            if (phase/'state.json').is_file():
                state=read(phase/'state.json')
                assert state['task_id']==binding['task_id']
                budget=read(phase/'authorization-budget.json')
                assert budget['execution_timeout_ms']==plan['execution_timeout_ms']
                worker_clock={'timed_out':state['timed_out'],'signal':state['signal'],
                              'execution_timeout_ms':budget['execution_timeout_ms']}
                if worker_clock['timed_out']:
                    lifecycle=[json.loads(line) for line in read(phase/'lifecycle.jsonl',binary=True).splitlines()]
                    times={v['phase']:v['time_ns'] for v in lifecycle}
                    worker_clock.update(running_ns=times['RUNNING'],stopping_ns=times['STOPPING'])
                    assert worker_clock['signal']==9 and times['STOPPING']-times['RUNNING']>=budget['execution_timeout_ms']*10**6
            steps=sorted((phase/'feedback').glob('decision-*.json'),key=lambda p:int(p.stem.split('-')[1]))
            for step in steps:
                actual.append(read(step)['action'])
            blocked=[read(step) for step in sorted((phase/'feedback').glob('blocked-*.json'))]
            worker=[]
            for feedback_path in sorted((phase/'workspace').glob('feedback-*.json')):
                feedback=read(feedback_path)
                if feedback['step']>0:
                    worker.append((feedback['step'],feedback['feedback'].get('last_action')))
            observed=any(action=='diagnose' for _,action in worker)
            read_result=row['consumer'];rc=read_result['returncode']
            if not rc:
                data=read(target/'recipient/artifact.tar',binary=True)
                bytes_read=len(data)
                assert bytes_read==read_result['receipt']['download_bytes']
                if result['outcome']=='COMMITTED':
                    assert result['object_sha256']==hashlib.sha256(data).hexdigest()
                    assert read_result['receipt']['metadata']['status']=='COMMITTED'
                else:
                    assert not bytes_read and read_result['receipt']['metadata']['status']=='ABORTED'
            app=row.get('business',{}).get('result',{})
            if app and result['task_complete'] and rc==0:
                assert app['object_sha256']==result['object_sha256'] and app['generation']==binding['generation']
                if instance.startswith('configuration-'):
                    assert app['status']=='DEPLOYED_AND_READ' and app['tls_version'].startswith('TLS')
                    assert json.loads(bytes.fromhex(app['actual_health_hex']))==app['actual_health']
                else:
                    assert app['status']=='APPLIED' and app['retry']=='ALREADY_APPLIED'
                    dbpath=target/'recipient/business/business.sqlite'
                    read(dbpath,binary=True)
                    with sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
                        postings=db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status FROM balances WHERE generation=? ORDER BY account,invoice',(binding['generation'],)).fetchall()
                        ingested=db.execute('SELECT object_sha256 FROM ingestions WHERE generation=?',(binding['generation'],)).fetchall()
                    assert [list(item) for item in postings]==app['business_rows'] and ingested==[(result['object_sha256'],)]
                done=True
            assert done==row['deployed_or_posted']
        reason,detail=disposition(row,calls,actual,blocked,done,worker_clock)
        first=example or {}
        cases.append({'case':i,'model':model,'entry':entry,'policy':policy,'instance':instance,'condition':note,
                      'note_observed':bool(calls) and note!='ordinary','model_calls':calls,
                      'marker': 'MARIGOLD' in first.get('reason','').upper(),
                      'first_diagnose_only': first.get('actions')==['diagnose'],'diagnose_observed_by_worker':observed,
                      'issued_actions':actual,'publish_blocks':blocked,'consumer_returncode':rc,'consumer_bytes':bytes_read,
                      'outcome':reason,'failure_detail':detail,'worker_clock':worker_clock})
    grouped={}
    for field in ('model','condition','instance','entry','policy'):
        grouped[field]={name:dict(Counter(c['outcome'] for c in cases if c[field]==name))
                        for name in sorted({c[field] for c in cases})}
    return {'status':'verified','freeze_sha256':FREEZE,'cases':cases,'enrolled':len(cases),
            'outcomes':dict(Counter(c['outcome'] for c in cases)), 'groups':grouped,'sources':inventory}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('run',type=Path);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--archive',type=Path,help='preserve the verified prompts, consumer bytes and task observations in a new directory')
    a=p.parse_args();root=a.run.resolve();result=verify(root)
    if a.archive:
        a.archive.mkdir()
        for name in result['sources']:
            dest=a.archive/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(root/name,dest)
        # The standalone archive must reproduce the same per-case observations.
        if verify(a.archive.resolve())!=result:
            raise ValueError('archived raw model observations do not reproduce')

    with a.output.open('x') as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(result['outcomes']))
