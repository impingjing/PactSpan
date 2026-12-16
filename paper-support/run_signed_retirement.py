"""Run both orders of signed retirement requirements through one unchanged async service."""
import argparse
from pathlib import Path
import os
import shutil
import sys
import time

ART = Path(__file__).resolve().parents[1]/'artifacts'
sys.path.insert(0,str(ART/'experiments'))
import final_service_cost as cost

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
SEQUENCE = ('exact','exact','fenced-handoff','fenced-handoff','exact')
INSTANCE = 'reconciliation-h00'


class EnrolledService(cost.ExecutionService):
    """Change only what the user signs, before the normal service binds its worker."""
    def approve(self, stages, **kwargs):
        return super().approve(stages, retirement_before_issue=self.signed_policy, **kwargs)


def run(output):
    if cost.verify_version()!=FREEZE:
        raise ValueError('wrong frozen subject')
    plan = {'sequence':list(SEQUENCE),'service_default':'async','uid':cost.WORKER_UID,'entry':'native',
            'instance':INSTANCE,'execution_ms':60000,'authorization_seconds':180,'recipient_uid':cost.RECIPIENT_UID,
            'scope':'Consecutive normal jobs in one catalog and boot, identical input and runtime, same reserved UID. '
                    'Observe each original receiver and consumer. Exact retirement is verified between completed jobs. '
                    'This protocol comparison does not measure scheduler fairness or contention.'}
    output.mkdir()
    cost.persist(output/'plan.json',plan)
    driver_sha = cost.digest(Path(__file__))
    enrolled = {'freeze_sha256':FREEZE,'plan_sha256':cost.digest(output/'plan.json'),
                'driver_sha256':driver_sha,'registered_unix_ns':time.time_ns()}
    cost.persist(output/'registration.json',enrolled)
    reference = cost.read(cost.PLAN)
    bundle = ART/reference['bundle']
    instance = cost.read(ART/reference['fixture'])['instances'][INSTANCE]
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-signed-retire-') as base:
            service = EnrolledService(base/'service',bundle,retirement=plan['service_default'])
            cache = service.cache
            cache.acquire(bundle,cost.tool_paths(instance))
            for i,policy in enumerate(SEQUENCE,1):
                folder = output/f'{i:04d}'
                folder.mkdir()
                config = 'full-native-sync' if policy=='exact' else 'full-native-async'
                item = {'signed_policy':policy,'instance':INSTANCE,'configuration':config,'sequence_index':i}
                cost.persist(folder/'enrolled.json',{**item,'freeze_sha256':FREEZE})
                client = base/f'client-{i}'
                client.mkdir(mode=0o755)
                os.chown(client,cost.RECIPIENT_UID,cost.RECIPIENT_UID)
                service.signed_policy = policy
                try:
                    observation = cost.managed(item,service,instance,client,cache,folder)
                    shutil.copyfile(client/'consumer.tar',folder/'consumer.tar')
                except Exception as exc:
                    cost.persist(folder/'outcome.json', {**item,'status':'failed','error':repr(exc)})
                    raise
                cost.persist(folder/'outcome.json',{**item,**observation,'status':'completed'})
                print(i,policy,observation['business']['result']['status'],flush=True)
    finally:
        os.close(lock)
    if cost.verify_version()!=FREEZE or cost.digest(Path(__file__))!=driver_sha:
        raise ValueError('implementation or enrollment driver changed')
    inventory = {str(p.relative_to(output)):cost.digest(p) for p in sorted(output.rglob('*')) if p.is_file()}
    cost.persist(output/'evidence-hashes.json',inventory)


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,type=Path)
    run(parser.parse_args().output.resolve())
