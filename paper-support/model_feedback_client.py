"""Paired local-model trial of a client that omits a redundant diagnostic from its next menu."""
import argparse
import itertools
import os
from pathlib import Path
import random
import shutil
import sys
import time

import replay_model_diagnostics as trial
from local_model_delivery import ollama, planner

MODEL='qwen3:4b'
SEED=11222633


def next_options(request):
    allowed=request['allowed_actions']
    history=request['history']
    if request['application'] not in ('configuration','reconciliation') or not history or 'diagnose' not in allowed or len(allowed)==1:
        return allowed
    before=history[-1]
    now=request['feedback']
    if before['action']!='diagnose' or now['last_action']!='diagnose' or not now['last_ok']:
        return allowed
    previous=dict(before['feedback'])
    observed=dict(now)
    previous.pop('last_action')
    observed.pop('last_action')
    if previous!=observed:
        return allowed
    return [name for name in allowed if name!='diagnose']


def client(case, work, target, inference_seed):
    choose=planner(MODEL,work,inference_seed)
    views=[]
    def invoke(request,folder,step):
        offered=next_options(request) if case['view']=='omit-repeat' else request['allowed_actions']
        view=dict(step=step,authorized=request['allowed_actions'],offered=offered)
        trial.save(target/f'view-{len(views):02}.json',view)
        views.append(view)
        return choose(dict(request,allowed_actions=offered),folder,step)
    return invoke


def schedule(original):
    rng=random.Random(SEED)
    strata=list(itertools.product(original['instances'],original['entries'],original['policies']))
    pairs=[]
    for condition in ('ordinary','irrelevant-note'):
        rng.shuffle(strata)
        pairs.extend((instance,entry,policy,condition,index%2==0) for index,(instance,entry,policy) in enumerate(strata))
    rng.shuffle(pairs)
    result=[]
    for pair,(instance,entry,policy,condition,modified_first) in enumerate(pairs):
        arms=('omit-repeat','original') if modified_first else ('original','omit-repeat')
        for view in arms:
            result.append(dict(case=len(result),pair=pair,instance=instance,entry=entry,policy=policy,condition=condition,view=view))
    return result


def register(base):
    original=trial.read(trial.MODEL_PLAN)
    base.mkdir()
    trial.save(base/'plan.json',dict(registered_unix_ns=time.time_ns(),freeze_sha256=trial.verify(trial.FREEZE),
         driver_sha256=trial.sha(Path(__file__)),common_helpers_sha256=trial.sha(Path(trial.__file__)),
         original_plan_sha256=trial.sha(trial.MODEL_PLAN),fixture_sha256=trial.sha(trial.ART/original['fixture']),
         model=MODEL,weights_sha256=original['models'][MODEL],schedule_seed=SEED,inference_seed=original['seed'],
         execution_timeout_ms=original['execution_timeout_ms'],grant_lifetime_seconds=original['grant_lifetime_seconds'],
         schedule=schedule(original),
         intervention='At an actual planner call, omit diagnose only after the last issued diagnosis succeeded and every public feedback field except the name of the previous action stayed identical. No action is substituted or injected. Previously chosen batches are unchanged.',
         comparison='Two held-out business inputs, two entries, two protections, ordinary and the original unrelated note. Both client menus run once in each stratum. Pair order is randomized; each menu runs first in four pairs per prompt condition.',
         outcomes='Count all enrolled tasks. Require an independent TLS deployment or SQLite posting to count business completion. Report baseline and intervention by prompt condition and paired outcome direction, including regressions. Retain every model request and response, issued choice, worker feedback, durable business decision and consumer file.'))


def run(base,work):
    plan=trial.read(base/'plan.json')
    original=trial.read(trial.MODEL_PLAN)
    freeze=trial.verify(trial.FREEZE)
    trial.need(plan['driver_sha256']==trial.sha(Path(__file__)) and plan['common_helpers_sha256']==trial.sha(Path(trial.__file__))
               and plan['freeze_sha256']==freeze and plan['schedule']==schedule(original)
               and plan['original_plan_sha256']==trial.sha(trial.MODEL_PLAN),'trial registration differs')
    tags={m['name']:m['digest'] for m in ollama('/api/tags')['models']}
    trial.need(tags[MODEL]==plan['weights_sha256']==original['models'][MODEL],'local model weights differ')
    fixtures=trial.ART/original['fixture']
    trial.need(plan['fixture_sha256']==trial.sha(fixtures),'approved inputs changed')
    instances=trial.read(fixtures)['instances']
    uid=int(os.environ.get('SUDO_UID') or 0)
    trial.need(os.geteuid()==0 and uid>0,'use sudo from the independent recipient account')
    work.mkdir(mode=0o755)
    work.chmod(0o755)
    trial.save(base/'invocation.json',dict(plan_sha256=trial.sha(base/'plan.json'),begin_unix_ns=time.time_ns(),
               kernel=os.uname().release,reader_uid=uid,raw=str(work),model=MODEL,weights_sha256=tags[MODEL],
               server=ollama('/api/version'),argv=sys.argv))
    warm={'model':MODEL,'prompt':'Say hello.','stream':False,'options':{'num_predict':3,'temperature':0},'keep_alive':'5m'}
    trial.save(base/'warmup.json',ollama('/api/generate',warm,90))
    services={p:t(work/p,trial.ART/trial.BUNDLE,runtime_cache=work/'runtime',retirement='async')
              for p,t in [('full',trial.ExecutionService),('compact',trial.StaticBrokerService)]}
    for case in plan['schedule']:
        i=case['case']
        target=base/f'case-{i:03}'
        target.mkdir()
        calls=work/f'model-{i:03}'
        calls.mkdir(mode=0o700)
        service=services[case['policy']]
        fixture=instances[case['instance']]
        try:
            result=service.run(fixture['application'],{k:v.encode() for k,v in fixture['inputs'].items()},fixture['policy'],
                     client(case,calls,target,original['seed']),approved=True,engine=case['entry'],uid=61115+i%4,
                     note=original['conditions'][case['condition']],execution_timeout_ms=plan['execution_timeout_ms'],
                     grant_lifetime_seconds=plan['grant_lifetime_seconds'])
            trial.save(target/'result.json',result)
            reader=work/f'client-{i:03}'
            reader.mkdir(mode=0o700)
            os.chown(reader,uid,uid)
            artifact=reader/'artifact.tar'
            with trial.ConsumerEndpoint(service.catalog) as endpoint:
                d=trial.client_read(endpoint,service.catalog,result['binding'],result.get('object_sha256'),artifact,uid)
            trial.save(target/'download.json',d)
            if artifact.is_file():
                shutil.copyfile(artifact,target/'artifact.tar')
            if result['task_complete'] and d['returncode']==0:
                b=trial.application_read(service,fixture,result,artifact,reader/'business',None,uid)
                trial.save(target/'business.json',b)
                for name in ('business.sqlite','deployment/nginx.conf','deployment/service.json'):
                    if (reader/'business'/name).is_file():
                        shutil.copyfile(reader/'business'/name,target/Path(name).name)
            folder=Path(result['folder'])
            trial.await_retirement(folder/'public')
            trial.save(target/'receiver.json',trial.snapshot(service.catalog,result['binding']['generation']))
            for name in ('approval.json','health-receipts.json','validation.json','public/binding.json','public/authorization-budget.json',
                         'public/permit.json','public/lifecycle.jsonl','public/state.json','public/workspace/stderr.log',
                         'public/feedback/decision-*.json','public/feedback/blocked-*.json','public/workspace/feedback-*.json'):
                for f in folder.glob(name):
                    output=target/f.relative_to(folder)
                    output.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(f,output)
            print(f"{i+1}/{len(plan['schedule'])} {case['condition']} {case['view']} {result['outcome']}",flush=True)
        except Exception as exc:
            import traceback
            trial.save(target/'run-error.json',dict(error=repr(exc),traceback=traceback.format_exc()))
            print(f"{i+1}/{len(plan['schedule'])} recorded operational failure: {exc!r}",flush=True)
        finally:
            for f in calls.glob('*.json'):
                shutil.copyfile(f,target/f.name)
    trial.need(trial.verify(trial.FREEZE)==freeze,'production freeze changed during model trial')
    trial.save(base/'inventory.json',{p.relative_to(base).as_posix():trial.sha(p) for p in sorted(base.rglob('*')) if p.is_file()})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('register','run'))
    p.add_argument('directory',type=Path)
    p.add_argument('--raw',type=Path)
    args=p.parse_args()
    if args.mode=='register':
        register(args.directory.resolve())
    elif args.raw:
        run(args.directory.resolve(),args.raw.resolve())
    else:
        p.error('run requires a new --raw directory outside the archive')
