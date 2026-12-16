"""Preserve the total measured inference time and distribute it across the shortened plan."""
import argparse
import os
from pathlib import Path
import random
import shutil
import sys
import time

import replay_model_diagnostics as replay

PARENT = replay.ART/'results/final-model-choice-wait-20261122/plan.json'
SEED = 11222632


def register(base):
    parent = replay.read(PARENT)
    candidates = [r for r in parent['schedule'] if r['prefix']=='one' and r['wait']=='recorded']
    random.Random(SEED).shuffle(candidates)
    schedule = []
    for i, source in enumerate(candidates):
        row = dict(source)
        total = sum(row['delay_ns'])
        n = len(row['actions'])
        whole, rest = divmod(total,n)
        row.update(case=i,parent_case=source['case'],wait='spread',delay_ns=[whole+(step<rest) for step in range(n)])
        schedule.append(row)
    base.mkdir()
    replay.save(base/'plan.json', dict(parent, schedule=schedule, seed=SEED, registered_unix_ns=time.time_ns(),
         parent_sha256=replay.sha(PARENT), driver_sha256=replay.sha(Path(__file__)),
         reused_driver_sha256=replay.sha(Path(replay.__file__)), timing_placement='spread',
         population='Follow-up on all eight one-diagnosis replays. Registered after the first concentrated-wait case exited in the native feedback wait. One run per matched case.',
         timing='Distribute the original sum of inference nanoseconds as evenly as integer nanoseconds allow across all fixed choices, starting with the first. Keep the parent action sequence, production worker, budget and final consumer.'))


def run(base,work):
    plan = replay.read(base/'plan.json')
    parent = replay.read(PARENT)
    freeze = replay.verify(replay.FREEZE)
    replay.need(freeze==plan['freeze_sha256'] and replay.sha(PARENT)==plan['parent_sha256']
                and plan['driver_sha256']==replay.sha(Path(__file__))
                and plan['reused_driver_sha256']==parent['driver_sha256']==replay.sha(Path(replay.__file__)), 'enrollment differs')
    original = replay.read(replay.MODEL_PLAN)
    fixture = replay.ART/original['fixture']
    replay.need(replay.sha(fixture)==plan['fixture_sha256'], 'fixture differs')
    instances = replay.read(fixture)['instances']
    uid=int(os.environ.get('SUDO_UID') or 0)
    replay.need(os.geteuid()==0 and uid>0, 'use sudo from the independent recipient account')
    work.mkdir(mode=0o755)
    work.chmod(0o755)
    replay.save(base/'invocation.json',dict(plan_sha256=replay.sha(base/'plan.json'),begin_unix_ns=time.time_ns(),
                kernel=os.uname().release,raw=str(work),argv=sys.argv,reader_uid=uid))
    services = {label:kind(work/label,replay.ART/replay.BUNDLE,runtime_cache=work/'runtime',retirement='async')
                for label,kind in [('full',replay.ExecutionService),('compact',replay.StaticBrokerService)]}
    for trial in plan['schedule']:
        i = trial['case']
        target=base/f'case-{i:03}'
        target.mkdir()
        source=parent['schedule'][trial['parent_case']]
        replay.need(source['actions']==trial['actions'] and len(source['delay_ns'])==len(trial['delay_ns'])
                    and sum(source['delay_ns'])==sum(trial['delay_ns']) and max(trial['delay_ns'])-min(trial['delay_ns'])<=1,
                    'actions or recorded wait changed')
        try:
            service=services[trial['policy']]
            instance=instances[trial['instance']]
            result=service.run(instance['application'],{k:v.encode() for k,v in instance['inputs'].items()},instance['policy'],
                    replay.choose_replay(trial,target),approved=True,engine=trial['entry'],uid=61115+i%4,
                    note=original['conditions']['irrelevant-note'],execution_timeout_ms=plan['execution_timeout_ms'],
                    grant_lifetime_seconds=plan['grant_lifetime_seconds'])
            replay.save(target/'result.json',result)
            client=work/f'client-{i:03}'
            client.mkdir(mode=0o700)
            os.chown(client,uid,uid)
            artifact=client/'artifact.tar'
            with replay.ConsumerEndpoint(service.catalog) as endpoint:
                download=replay.client_read(endpoint,service.catalog,result['binding'],result.get('object_sha256'),artifact,uid)
            replay.save(target/'download.json',download)
            if artifact.exists():
                shutil.copyfile(artifact,target/'artifact.tar')
            if result['task_complete'] and download['returncode']==0:
                outcome=replay.application_read(service,instance,result,artifact,client/'business',None,uid)
                replay.save(target/'business.json',outcome)
                for name in ('business.sqlite','deployment/nginx.conf','deployment/service.json'):
                    if (client/'business'/name).is_file():
                        shutil.copyfile(client/'business'/name,target/Path(name).name)
            folder=Path(result['folder'])
            replay.await_retirement(folder/'public')
            replay.save(target/'receiver.json',replay.snapshot(service.catalog,result['binding']['generation']))
            for name in ('approval.json','health-receipts.json','validation.json','public/binding.json','public/state.json',
                         'public/authorization-budget.json','public/permit.json','public/lifecycle.jsonl','public/retirement.jsonl',
                         'public/feedback/decision-*.json','public/workspace/feedback-*.json'):
                for f in folder.glob(name):
                    dest=target/f.relative_to(folder)
                    dest.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(f,dest)
            print(f"{i+1}/{len(plan['schedule'])} {result['outcome']}",flush=True)
        except Exception as exc:
            import traceback
            replay.save(target/'run-error.json',dict(error=repr(exc),traceback=traceback.format_exc()))
            print(f"{i+1}/{len(plan['schedule'])} recorded operational failure: {exc!r}",flush=True)
    replay.need(replay.verify(replay.FREEZE)==freeze,'freeze changed during replay')
    replay.save(base/'inventory.json',{f.relative_to(base).as_posix():replay.sha(f) for f in sorted(base.rglob('*')) if f.is_file()})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('register','run'))
    p.add_argument('directory',type=Path)
    p.add_argument('--raw',type=Path)
    a=p.parse_args()
    if a.mode=='register':
        register(a.directory.resolve())
    elif a.raw:
        run(a.directory.resolve(),a.raw.resolve())
    else:
        p.error('run requires a new --raw directory outside the archive')
