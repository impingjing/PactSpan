"""Compare final-only validation with direct publication using the same ordinary native applications."""
import argparse
import itertools
import os
from pathlib import Path
import platform
import random
import shutil
import sys
import time

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
import final_service_cost as cost
from validator_only_delivery import deliver

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
READER = SUPPORT/'validator_only_delivery.py'
ARMS = ('host', 'validator')
SEED = 221126


def schedule(pilot):
    rng = random.Random(SEED)
    cards = []
    for cohort, blocks, conditions in (
            ('cost', 1 if pilot else 30, list(itertools.product(
                ('configuration-h00','reconciliation-h00'), ('cold','warm'), ('ready',)))),
            ('availability', 1 if pilot else 2, list(itertools.product(
                ('configuration-h01','reconciliation-h00'), ('warm',), ('ready','delayed'))))):
        for block in range(1,blocks+1):
            for condition in rng.sample(conditions,len(conditions)):
                instance, temperature, witness = condition
                index = conditions.index(condition)
                arm_order = ARMS if (index+block)%2 else tuple(reversed(ARMS))
                for arm in arm_order:
                    cards.append(dict(cohort=cohort,block=block,instance=instance,temperature=temperature,
                                      witness=witness,arm=arm))
    return cards


def trial(card, folder, job, cache, bundle, instance, tools, package):
    client, releases = job/'client', job/'releases'
    client.mkdir(mode=0o755)
    os.chown(client,cost.RECIPIENT_UID,cost.RECIPIENT_UID)
    releases.mkdir(mode=0o755)
    (releases/'.pending').mkdir(mode=0o700)
    source = job/'direct'
    witness_file = job/'receipts.json'
    started = time.monotonic_ns()
    deadline = started + 180_000_000_000
    raw,data = cost.direct_subject('host-native',cache,bundle,tools,instance,package,source,cost.WORKER_UID)
    target = releases/raw['generation']
    attempts,reads = [],[]

    def provide():
        cost.persist(witness_file,raw['health'])
        return time.monotonic_ns()

    def offer():
        decision = deliver(card['arm'],data,instance,witness_file,target,cost.RECIPIENT_UID,deadline)
        attempts.append(decision)

    def observe():
        path = client/f'read-{len(reads)}.tar'
        view = cost.client([READER,target,path])
        reads.append(view)
        return path

    def consume(path):
        os.link(path,client/'consumer.tar')
        return cost.recipient(client,instance['application'],raw['generation'],cost.digest(path),
                              Path(raw['tools_directory'])/'nginx',instance,raw['health'])[0]

    available_ns = provide() if card['witness'] == 'ready' else None
    offer()
    first = observe()
    business = consume(first) if reads[0]['result']['status'] == 'read' else None
    if available_ns is None:
        available_ns = provide()
    if card['cohort'] == 'availability':
        if business is None:
            offer()
        last = observe()
        if business is None:
            business = consume(last)
    if business is None:
        raise ValueError('ordinary published artifact was unavailable')
    # Preserve the independent read and business files after the measured calls.
    cost.persist(folder/'direct.json',raw)
    shutil.copyfile(witness_file,folder/'receipts.json')
    shutil.copyfile(source/'received/object.bin',folder/'staged.bin')
    for i in range(len(reads)):
        shutil.copyfile(client/f'read-{i}.tar',folder/f'read-{i}.tar')
    if instance['application'] == 'reconciliation':
        shutil.copyfile(client/'business/business.sqlite',folder/'business.sqlite')
    else:
        for name in ('nginx.conf','service.json'):
            shutil.copyfile(client/'business/deployment'/name,folder/('deployed-'+name))
    info = target.stat()
    return dict(status='completed',generation=raw['generation'],start_ns=started,original_deadline_ns=deadline,
                witness_available_ns=available_ns,attempts=attempts,reads=reads,business=business,
                release_mode=info.st_mode & 0o777,release_uid=info.st_uid,release_gid=info.st_gid)


def run(output,pilot):
    if cost.verify_version() != FREEZE:
        raise ValueError('unexpected production freeze')
    ref = cost.read(cost.PLAN)
    fixture = ART/ref['fixture']
    instances = cost.read(fixture)['instances']
    deck = schedule(pilot)
    output.mkdir(mode=0o700)
    cost.persist(output/'plan.json',dict(pilot=pilot,schedule=deck,seed=SEED,freeze_sha256=FREEZE,
        fixture_sha256=cost.digest(fixture),cost_plan_sha256=cost.digest(cost.PLAN),worker_seconds=60,
        original_release_seconds=180,renewed=False,inputs=sorted({i['instance'] for i in deck}),
        scope='Both arms run host-native, stage real bytes, and atomically publish the same way. Only one arm '
              'applies the frozen output validator before publication. Availability cases withhold the original '
              'witness from this final check until an independent read and, when delivered, business consumption. '
              'Only normally available h00 pairs enter cost distributions. Cold means an empty runtime cache.'))
    sources = [Path(__file__), READER]
    for path in sources:
        shutil.copyfile(path,output/path.name)
    registered = dict(plan_sha256=cost.digest(output/'plan.json'),sources={p.name:cost.digest(p) for p in sources},
                      monotonic_ns=time.monotonic_ns(),unix_ns=time.time_ns(),kernel=platform.release())
    cost.persist(output/'registration.json',registered)
    bundle = ART/ref['bundle']
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-validator-delivery-') as working:
            hot = cost.RuntimeCache(working/'warm')
            tools = {n:cost.tool_paths(instances[n]) for n in {i['instance'] for i in deck}}
            packages = {n:cost.allowed_package(bundle,paths,instances[n]) for n,paths in tools.items()}
            for paths in tools.values():
                hot.acquire(bundle,paths)
            for i,card in enumerate(deck,1):
                name = card['instance']
                folder = output/f'{i:04}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json',card)
                with cost.workspace(dir=working,prefix='job-') as job:
                    cache = hot if card['temperature']=='warm' else cost.RuntimeCache(job/'cold')
                    try:
                        result = trial(card,folder,job,cache,bundle,instances[name],tools[name],packages[name])
                    except Exception as exc:
                        cost.persist(folder/'outcome.json',dict(status='failed',reason=repr(exc)))
                        raise
                cost.persist(folder/'outcome.json',result)
                if i==1 or i%16==0 or i==len(deck):
                    print(i,'/',len(deck),card['cohort'],card['arm'],result['business']['result']['status'],flush=True)
    finally:
        os.close(lock)
    if cost.verify_version()!=FREEZE or {p.name:cost.digest(p) for p in sources}!=registered['sources']:
        raise ValueError('experiment or production source changed')
    cost.persist(output/'evidence-hashes.json',
        {str(p.relative_to(output)):cost.digest(p) for p in sorted(output.rglob('*')) if p.is_file()})


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    parser.add_argument('--pilot',action='store_true')
    args=parser.parse_args()
    run(args.output.resolve(),args.pilot)
