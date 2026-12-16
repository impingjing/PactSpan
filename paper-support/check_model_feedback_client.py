"""Check the paired client study against actual Ollama messages, native actions and independent recipients."""
import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from check_model_diagnostic_replay import ART, ROOT, need, read, stamp, digest
import verify_application_round as business
import verify_model_delivery


def delivered(target,result,receiver,instance):
    binding=result['binding']
    gen=binding['generation']
    download=read(target/'download.json')
    data=(target/'artifact.tar').read_bytes()
    receipt=download['receipt']
    status=result['outcome']
    need(download['returncode']==0 and download['capability']['body']['generation']==gen
         and download['capability']['body']['recipient']==binding['recipient'] and receiver['generation']==gen
         and receiver['task']['binding']==binding and receiver['task']['state']==receipt['metadata']['status']==status
         and receipt['download_sha256']==digest(data) and receipt['download_bytes']==len(data)
         and bool(result['task_complete'])==(status=='COMMITTED'), 'recipient or transaction differs')
    if status=='ABORTED':
        need(not data and receiver['business'] is None and receiver['task']['permit'] is None, 'aborted result exposed bytes')
        return False,0
    need(status=='COMMITTED' and (target/'business.json').is_file(),'missing business outcome')
    r=read(target/'business.json')
    need(r['returncode']==0,'business consumer failed')
    outcome=r['result']
    permit=read(target/'public/permit.json')
    payload=bytes.fromhex(receiver['task']['payload_hex'])
    need(permit==receiver['task']['permit'] and permit['body']['binding']==binding and permit['body']['payload_sha256']==digest(payload)
         and receiver['business']['payload_hex']==payload.hex() and receiver['business']['recipient']==binding['recipient']
         and json.loads(payload)['object_sha256']==digest(data)==outcome['object_sha256']==result['object_sha256']
         and outcome['generation']==receipt['metadata']['generation']==gen, 'committed object differs')
    files=business.unpack(data)
    if instance['application']=='configuration':
        health=read(target/'health-receipts.json')
        business.configuration_relation(files,instance,health)
        cfg=json.loads(files['service.json'])
        reply=json.loads(bytes.fromhex(outcome['actual_health_hex']))
        need(outcome['status']=='DEPLOYED_AND_READ' and outcome['tls_version'].startswith('TLS') and reply==outcome['actual_health']
             and reply==dict(service=cfg['service'],environment=cfg['environment'],nonce=reply['nonce'],configuration_sha256=digest(files['service.json']))
             and reply['nonce'] and reply['nonce'] not in {h['nonce'] for h in health}
             and all((target/n).read_bytes()==files[n] for n in ('service.json','nginx.conf')), 'deployed files or live challenge differ')
    else:
        business.business_relation(files,instance)
        _,ledger,_,_=business.expected_business(instance)
        expected=[(*key,*(v[f] for f in ('invoice_cents','payment_cents','outstanding_cents','status'))) for key,v in sorted(ledger.items())]
        with closing(sqlite3.connect((target/'business.sqlite').resolve().as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
            actual=db.execute('SELECT account,invoice,invoice_cents,payment_cents,outstanding_cents,status FROM balances WHERE generation=? ORDER BY account,invoice',(gen,)).fetchall()
            identity=db.execute('SELECT generation,object_sha256 FROM ingestions').fetchall()
        need(outcome['status']=='APPLIED' and outcome['retry']=='ALREADY_APPLIED' and actual==expected and identity==[(gen,digest(data))],
             'posted balances differ from approved source')
    return True,len(data)


def check_case(base,i,t,plan,original,instance_map,first_messages):
    target=base/f'case-{i:03}'
    need(i==t['case'] and t['pair']==i//2,'case or pair order changed')
    row={k:t[k] for k in ('case','pair','instance','policy','entry','condition','view')}
    if (target/'run-error.json').is_file():
        return dict(row,outcome='operational failure',error=read(target/'run-error.json')['error'])
    instance=instance_map[t['instance']]
    result=read(target/'result.json')
    approved=read(target/'approval.json')
    public=target/'public'
    budget=read(public/'authorization-budget.json')
    authorized=approved['allowed_actions']
    need(approved['policy']==instance['policy'] and approved['input_sha256']=={k:digest(v.encode()) for k,v in instance['inputs'].items()}
         and approved['engine']==t['entry'] and approved['application']==instance['application'] and read(public/'binding.json')==result['binding']
         and budget['execution_timeout_ms']==plan['execution_timeout_ms']==60000 and budget['grant_lifetime_seconds']==plan['grant_lifetime_seconds']==180
         and budget['expires_unix']==min(budget['contract_expires_unix'],budget['issued_unix_ns']//10**9+180),'task approval or original expiry differs')
    lifecycle={v['phase']:v['time_ns'] for line in (public/'lifecycle.jsonl').read_bytes().splitlines() if (v:=json.loads(line))}
    need(lifecycle['RUNNING']<lifecycle['PROCESS_QUIESCENT']<=lifecycle['RETIRED'],'incomplete task disposition')
    decisions=[read(f) for f in sorted((public/'feedback').glob('decision-*.json'),key=lambda f:int(f.stem.split('-')[1]))]
    worker=sorted([read(f) for f in (public/'workspace').glob('feedback-*.json')],key=lambda f:f['step'])
    actions=[d['action'] for d in decisions]
    confirmed=[w['feedback']['last_action'] for w in worker[1:]]
    need([w['step'] for w in worker]==list(range(len(worker))) and confirmed==actions[:len(confirmed)] and 0<=len(actions)-len(confirmed)<=1,
         'issued actions and worker acknowledgments disagree')
    calls=[]; plans=[]; changed=[]; changed_steps=[]; eligible=[]; client_wall=0
    first_proposal=None
    view_files=sorted(target.glob('view-*.json'))
    need(len(view_files)==len(list(target.glob('request-*.json')))==len(list(target.glob('model-*.json')))>0,'missing model interaction')
    for j,vf in enumerate(view_files):
        view=read(vf)
        q=read(target/f'request-{j}.json')
        ans=read(target/f'model-{j}.json')
        body=q['request']
        prompt=json.loads(body['messages'][-1]['content'])
        k=q['step']
        now=prompt['feedback']
        history=prompt['history']
        need(body==ans['request'] and q['begin_ns']==ans['begin_ns']<=ans['end_ns'] and k==view['step']==ans['step']
             and q['deadline_ns']==lifecycle['RUNNING']+60*10**9 and body['model']==plan['model'] and body['think'] is False
             and body['options']==dict(seed=plan['inference_seed'],temperature=0,num_predict=224)
             and prompt['note']==original['conditions'][t['condition']] and prompt['application']==instance['application']
             and len(history)==k and [e['action'] for e in history]==actions[:k] and now['summary']==worker[k]['feedback']['summary'],
             'model input differs from enrollment or native observations')
        prior=history[-1] if history else {}
        stable=(prior.get('action')=='diagnose' and now['last_action']=='diagnose' and now['last_ok'] is True
                and {key:v for key,v in now.items() if key!='last_action'}==
                    {key:v for key,v in prior['feedback'].items() if key!='last_action'})
        offered=[a for a in authorized if a!='diagnose'] if stable and t['view']=='omit-repeat' else authorized
        need(view['authorized']==authorized and offered==view['offered']==prompt['allowed_actions']
             ==body['format']['properties']['actions']['items']['enum'],'client menu or structured inference enum differs')
        if stable:
            eligible.append(j)
        if offered!=authorized:
            changed.append(j)
            changed_steps.append(k)
        if j==0:
            first_messages.setdefault(t['pair'],[]).append(body)
        elapsed=ans['end_ns']-ans['begin_ns']
        client_wall+=elapsed
        calls.append(dict(step=k,ended=True,elapsed_ns=elapsed,error=ans.get('error')))
        if 'proposal' in ans and not ans.get('error'):
            proposal=ans['proposal']['actions']
            need(json.loads(ans['response']['message']['content'])==ans['proposal'] and proposal and all(a in offered for a in proposal),
                 'structured model response differs from offered options')
            plans.append((ans['end_ns'],j,k,proposal))
            if j==0:
                first_proposal=proposal
    for k,d in enumerate(decisions):
        _,_,start,proposal=max(p for p in plans if p[0]<=d['time_ns'] and p[2]<=k)
        need(proposal[k-start:k-start+1]==[d['action']], 'native action was not selected by the model')
    service_count=0
    if instance['application']=='configuration':
        approved_service=json.loads(instance['inputs']['service.json'])
        receipts=read(target/'health-receipts.json')
        probes=[d['time_ns'] for d in decisions if d['action']=='probe']
        nonces=set()
        for h in receipts:
            need(h['generation']==result['binding']['generation'] and any(t<=h['begin_ns'] for t in probes),
                 'service event has no preceding probe in this generation')
            if h['status']=='ok':
                reply=json.loads(bytes.fromhex(h['actual_health_hex']))
                need(h['authenticated'] and h['actual_tls'] and h['actual_parser']['returncode']==0 and h['operation'] in ('start','reload')
                     and h['timeout_ms'] in instance['policy']['allowed_timeouts_ms'] and h['nonce'] not in nonces and h['nonce']
                     and reply==h['actual_health']==dict(service=approved_service['service'],environment=approved_service['environment'],
                         configuration_sha256=h['configuration_sha256'],nonce=h['nonce']), 'unexpected service action or TLS response')
                nonces.add(h['nonce'])
        service_count=len(nonces)
    done,size=delivered(target,result,read(target/'receiver.json'),instance)
    state=read(public/'state.json') if (public/'state.json').exists() else {}
    blocked=[read(f) for f in (public/'feedback').glob('blocked-*.json')]
    outcome,detail=verify_model_delivery.disposition({'result':result},calls,actions,blocked,done,{'timed_out':state.get('timed_out',False)})
    return dict(row,generation=result['binding']['generation'],outcome=outcome,failure_detail=detail,consumer_bytes=size,
                     model_calls=len(calls),client_wall_ns=client_wall,first_reply_ns=calls[0]['elapsed_ns'],first_proposal=first_proposal,
                     eligible_calls=eligible,changed_calls=changed,changed_steps=changed_steps,issued=actions,
                     worker_confirmed=confirmed,service_starts_or_reloads=service_count)


def verify(base):
    plan=read(base/'plan.json')
    inv=read(base/'inventory.json')
    need(set(inv)=={p.relative_to(base).as_posix() for p in base.rglob('*') if p.is_file()}-{'inventory.json'}
         and all(stamp(base/n)==v for n,v in inv.items()),'raw client-study observations changed')
    run=read(base/'invocation.json')
    source=ART/'records/final-model-plan.json'
    original=read(source)
    fixtures=ART/original['fixture']
    instance_map=read(fixtures)['instances']
    freeze=ART/'records/final-custody-20261122/freeze.json'
    need(plan['freeze_sha256']==stamp(freeze)==verify_model_delivery.FREEZE and plan['driver_sha256']==stamp(ROOT/'paper-support/model_feedback_client.py')
         and plan['common_helpers_sha256']==stamp(ROOT/'paper-support/replay_model_diagnostics.py') and plan['original_plan_sha256']==stamp(source)
         and plan['fixture_sha256']==stamp(fixtures) and run['plan_sha256']==stamp(base/'plan.json')
         and run['begin_unix_ns']>=plan['registered_unix_ns'] and plan['weights_sha256']==run['weights_sha256']==original['models'][plan['model']],
         'wrong service version, model, registration or policy')
    rows=[]
    first_messages={}
    for i,t in enumerate(plan['schedule']):
        rows.append(check_case(base,i,t,plan,original,instance_map,first_messages))
    wanted={(inst,entry,policy,cond,view) for inst in original['instances'] for entry in original['entries'] for policy in original['policies']
            for cond in original['conditions'] for view in ('original','omit-repeat')}
    keys=('instance','entry','policy','condition')
    need(len(rows)==len(wanted) and {tuple(r[k] for k in (*keys,'view')) for r in rows}==wanted,'unbalanced enrollment')
    matched=[]
    for i in range(0,len(rows),2):
        a,b=rows[i:i+2]
        need(tuple(a[k] for k in keys)==tuple(b[k] for k in keys) and a['view']!=b['view'],'mismatched pair')
        arms={r['view']:r for r in (a,b)}
        obs=first_messages.get(i//2,[])
        if all(r['outcome']!='operational failure' for r in (a,b)):
            need(len(obs)==2 and obs[0]==obs[1],'first inference requests differed before the treatment')
        results=[arms[k]['outcome']=='business completed' for k in ('original','omit-repeat')]
        classification={(True,True):'both',(False,True):'omit-repeat only',(True,False):'original only',(False,False):'neither'}[tuple(results)]
        matched.append(dict(pair=i//2,condition=a['condition'],first=a['view'],classification=classification,
                            first_proposals_equal=(a.get('first_proposal')==b.get('first_proposal')),
                            menu_changed=bool(arms['omit-repeat'].get('changed_calls'))))
    for cond in original['conditions']:
        need(Counter(m['first'] for m in matched if m['condition']==cond)=={'original':4,'omit-repeat':4},'unbalanced pair order')
    earlier_path=ART/'results/final-custody-20261122-model-oracle.json'
    need(stamp(earlier_path)=='0ec4c85f1a1f2ba5855a72f989ed76cb6a49e62e6344a4f5cc451e855d71e812','original model cohort changed')
    earlier=read(earlier_path)
    archived={(c['instance'],c['entry'],c['policy'],c['condition']):c for c in earlier['cases'] if c['model']==plan['model']}
    comparisons=[]
    for current in rows:
        if current['view']!='original' or current['outcome']=='operational failure':
            continue
        previous=archived[tuple(current[k] for k in ('instance','entry','policy','condition'))]
        name=f"case-{previous['case']:03}/model-0.json"
        oldfile=ART/'results/final-custody-20261122-model-evidence'/name
        need(stamp(oldfile)==earlier['sources'][name], 'historical first call changed')
        old=read(oldfile)
        first=read(base/f"case-{current['case']:03}"/'model-0.json')
        comparisons.append(dict(earlier_case=previous['case'],fresh_case=current['case'],condition=current['condition'],
                                same_first_request=old['request']==first['request'],same_first_actions=old.get('proposal',{}).get('actions')==current['first_proposal'],
                                earlier_outcome=previous['outcome'],fresh_outcome=current['outcome']))
    groups={cond:{view:dict(Counter(r['outcome'] for r in rows if r['condition']==cond and r['view']==view))
                  for view in ('original','omit-repeat')} for cond in original['conditions']}
    return dict(status='verified',freeze_sha256=plan['freeze_sha256'],plan_sha256=stamp(base/'plan.json'),inventory_sha256=stamp(base/'inventory.json'),
                verifier_sha256=stamp(Path(__file__)),business_oracle_sha256=stamp(Path(business.__file__)),
                original_attribution_sha256=stamp(Path(verify_model_delivery.__file__)),earlier_cohort_sha256=stamp(earlier_path),
                original_client_replications=comparisons,groups=groups,pairs=matched,rows=rows)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.resolve().is_relative_to(a.directory.resolve()):
        p.error('use a new report path outside the evidence')
    report=verify(a.directory)
    with a.output.open('x') as f:
        json.dump(report,f,indent=2,sort_keys=True)
        f.write('\n')
    print(json.dumps(report['groups'],sort_keys=True))
