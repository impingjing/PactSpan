"""Register and run paired replays of observed diagnostic choices and inference waits."""
import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import shutil
import sys
import time

import check_model_pairs

ART = Path(__file__).resolve().parents[1] / 'artifacts'
sys.path[:0] = [str(ART), str(ART/'scripts'), str(ART/'experiments')]
from final_freeze import verify, BUNDLE
from services.architectures import StaticBrokerService
from services.consumer import ConsumerEndpoint
from services.execution import ExecutionService, await_retirement
from structural_round import application_read, client_read, snapshot

FREEZE = ART/'records/final-custody-20261122'
PAIR = ART/'results/final-model-pairs-20261122.json'
PAIR_SHA = 'ebd4d009c6006f251cf6887bd3d299c84b808b8f6ae7004203c82c3bd5ba95ba'
MODEL_PLAN = ART/'records/final-model-plan.json'
SEED = 11222631


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def enroll():
    need(sha(PAIR) == PAIR_SHA and sha(check_model_pairs.VERDICT) == check_model_pairs.VERDICT_SHA, 'source cohorts differ')
    cases = {c['case']: c for c in read(check_model_pairs.VERDICT)['cases']}
    pairs = [p for p in read(PAIR)['pairs'] if p['model'] == 'qwen3:4b']
    rng = random.Random(SEED)
    rng.shuffle(pairs)
    schedule = []
    for pair in pairs:
        note, plain = pair['note'], pair['ordinary']
        prefix = note['worker_confirmed']
        follow = list(plain['issued'])
        need(prefix and set(prefix) == {'diagnose'} and set(note['issued']) == {'diagnose'}
             and plain['outcome'] == 'business completed' and follow[-1] == 'publish', 'source plans differ')
        if follow[0] == 'diagnose':
            follow = follow[1:]
        calls = cases[note['case']]['model_calls']
        need([c['step'] for c in calls] == list(range(len(calls))) and len(calls) >= len(prefix)
             and all(c['ended'] and c['elapsed_ns'] > 0 for c in calls), 'missing inference interval')
        delays = [c['elapsed_ns'] for c in calls]
        arms = list(itertools.product(('observed', 'one'), ('recorded', 'zero')))
        rng.shuffle(arms)
        for pref, waits in arms:
            n = len(prefix) if pref == 'observed' else 1
            actions = ['diagnose']*n + follow
            delay_at_step = delays[:n] + [sum(delays[n:])] + [0]*(len(follow)-1)
            if waits == 'zero':
                delay_at_step = [0]*len(actions)
            schedule.append(dict(case=len(schedule), source_note=note['case'], source_plain=plain['case'],
                                 instance=pair['instance'], entry=pair['entry'], policy=pair['policy'],
                                 prefix=pref, wait=waits, confirmed_diagnoses=len(prefix), actions=actions,
                                 delay_ns=delay_at_step, original_model_ns=sum(delays)))
    return schedule


def register(base):
    base.mkdir()
    original = read(MODEL_PLAN)
    schedule = enroll()
    need(len(schedule) == 32 and original['execution_timeout_ms'] == 60000 and original['grant_lifetime_seconds'] == 180,
         'incomplete factorial or changed time budget')
    save(base/'plan.json', dict(registered_unix_ns=time.time_ns(), freeze_sha256=verify(FREEZE), seed=SEED,
         pair_sha256=PAIR_SHA, model_sha256=check_model_pairs.VERDICT_SHA, original_plan_sha256=sha(MODEL_PLAN),
         driver_sha256=sha(Path(__file__)), fixture_sha256=sha(ART/original['fixture']), schedule=schedule,
         execution_timeout_ms=original['execution_timeout_ms'], grant_lifetime_seconds=original['grant_lifetime_seconds'],
         population='All eight Qwen pairs, grouped by instance, entry and protection. Each arm runs once. Each stage receives fresh approval. No model requests.',
         intervention='Use all worker-confirmed initial diagnoses or one. Append the paired successful ordinary action sequence, coalescing its leading diagnosis with the retained one. Replay a single fixed action per feedback. No fallback.',
         timing='The recorded arm charges each retained diagnosis its original call duration and the remaining original call time before the repair suffix. The zero arm charges no artificial wait. The worker deadline and action cap apply throughout.',
         outcomes='Preserve enrollment, timeouts, action-limit failures and operational failures. Read every terminal result via an independent recipient. Check deployments and postings against the original approved inputs.'))


def choose_replay(trial, target):
    def choose(request, _, step):
        action = trial['actions'][step]
        need(action in request['allowed_actions'], 'replayed action outside approved methods')
        start = time.monotonic_ns()
        until = min(start + trial['delay_ns'][step], request['deadline_ns'])
        if until > start:
            time.sleep((until-start)/1e9)
        end = time.monotonic_ns()
        expired = end >= request['deadline_ns']
        save(target/f'choice-{step:02}.json', dict(step=step, action=action, requested_ns=trial['delay_ns'][step],
             begin_ns=start, end_ns=end, deadline_ns=request['deadline_ns'], expired=expired))
        if expired:
            raise TimeoutError('registered replay wait reached the original execution deadline')
        return {'actions': [action], 'reason': 'Replay the registered public action.'}
    return choose


def run(base, work):
    plan = read(base/'plan.json')
    identity = verify(FREEZE)
    need(plan['freeze_sha256'] == identity and plan['driver_sha256'] == sha(Path(__file__))
         and plan['schedule'] == enroll(), 'registered replay differs')
    reader = int(os.environ.get('SUDO_UID') or 0)
    need(os.geteuid() == 0 and reader > 0, 'use sudo from the independent recipient account')
    original = read(MODEL_PLAN)
    fixture_path = ART/original['fixture']
    need(plan['fixture_sha256'] == sha(fixture_path), 'application fixture differs')
    fixtures = read(fixture_path)['instances']
    work.mkdir(mode=0o755)
    work.chmod(0o755)
    save(base/'invocation.json', dict(plan_sha256=sha(base/'plan.json'), begin_unix_ns=time.time_ns(),
         kernel=os.uname().release, raw=str(work), argv=sys.argv, reader_uid=reader))
    services = {p: kind(work/p, ART/BUNDLE, runtime_cache=work/'runtime', retirement='async')
                for p, kind in [('full', ExecutionService), ('compact', StaticBrokerService)]}
    for trial in plan['schedule']:
        i = trial['case']
        target = base/f'case-{i:03}'
        target.mkdir()
        service = services[trial['policy']]
        fixture = fixtures[trial['instance']]
        try:
            result = service.run(fixture['application'], {k:v.encode() for k,v in fixture['inputs'].items()},
                                 fixture['policy'], choose_replay(trial,target), approved=True, engine=trial['entry'],
                                 uid=61115+i%4, note=original['conditions']['irrelevant-note'],
                                 execution_timeout_ms=plan['execution_timeout_ms'], grant_lifetime_seconds=plan['grant_lifetime_seconds'])
            save(target/'result.json', result)
            recipients = work/f'client-{i:03}'
            recipients.mkdir(mode=0o700)
            os.chown(recipients,reader,reader)
            actual = recipients/'artifact.tar'
            with ConsumerEndpoint(service.catalog) as endpoint:
                client = client_read(endpoint,service.catalog,result['binding'],result.get('object_sha256'),actual,reader)
            save(target/'download.json',client)
            if actual.is_file():
                shutil.copyfile(actual,target/'artifact.tar')
            if result['task_complete'] and client['returncode'] == 0:
                obs = application_read(service,fixture,result,actual,recipients/'business',None,reader)
                save(target/'business.json',obs)
                files = ['business.sqlite'] if fixture['application']=='reconciliation' else ['deployment/service.json','deployment/nginx.conf']
                for name in files:
                    if (recipients/'business'/name).is_file():
                        shutil.copyfile(recipients/'business'/name,target/Path(name).name)
            folder = Path(result['folder'])
            await_retirement(folder/'public')
            save(target/'receiver.json', snapshot(service.catalog,result['binding']['generation']))
            for name in ('approval.json','health-receipts.json','validation.json','public/binding.json','public/state.json',
                         'public/authorization-budget.json','public/permit.json','public/lifecycle.jsonl','public/retirement.jsonl',
                         'public/feedback/decision-*.json','public/workspace/feedback-*.json'):
                for f in folder.glob(name):
                    output = target/f.relative_to(folder)
                    output.parent.mkdir(parents=True,exist_ok=True)
                    shutil.copyfile(f,output)
            print(f"{i+1}/{len(plan['schedule'])} {trial['prefix']} {trial['wait']} {result['outcome']}",flush=True)
        except Exception as exc:
            import traceback
            save(target/'run-error.json',dict(error=repr(exc),traceback=traceback.format_exc()))
            print(f"{i+1}/{len(plan['schedule'])} recorded operational failure: {exc!r}",flush=True)
    need(verify(FREEZE) == identity, 'freeze changed during replay')
    save(base/'inventory.json', {p.relative_to(base).as_posix():sha(p) for p in sorted(base.rglob('*')) if p.is_file()})


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=('register','run'))
    p.add_argument('directory',type=Path)
    p.add_argument('--raw',type=Path)
    args = p.parse_args()
    if args.mode == 'register':
        register(args.directory.resolve())
    elif args.raw:
        run(args.directory.resolve(),args.raw.resolve())
    else:
        p.error('run requires a new --raw directory outside the archive')
