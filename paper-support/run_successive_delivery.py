"""Measure two approved ledger tasks when the second arrives after the first recipient posts."""
import argparse
import json
import os
from pathlib import Path
import random
import shutil
import sys
import time

ART = Path(__file__).resolve().parents[1] / 'artifacts'
sys.path.insert(0, str(ART/'experiments'))
import final_service_cost as cost
from services.execution import await_retirement

FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
INSTANCES = ('reconciliation-h00', 'reconciliation-h01')
SEED = 221122


def schedule(pilot):
    rng = random.Random(SEED)
    cards = []
    for block in range(1, 2 if pilot else 31):
        slots = [1, 2]
        rng.shuffle(slots)
        for capacity in slots:
            orders = ('sync', 'async') if (block + capacity) % 2 else ('async', 'sync')
            for mode in orders:
                cards.append(dict(block=block, slots=capacity, mode=mode))
    return cards


def deliver(service, endpoint, instance, uid, deadline, client, folder):
    client.mkdir(mode=0o755)
    os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    inputs = {name: text.encode() for name, text in instance['inputs'].items()}
    submitted = time.monotonic_ns()
    with service.prepare('reconciliation', inputs, instance['policy'], uid=uid) as prepared:
        contract = service.approve({'main': prepared}, approved=True, expires_unix=deadline)
        result = service.execute(prepared, contract, 'main', lambda request, *_: cost.fixed_choice(request),
                                 finalization='parallel', reuse_validation=True)
    returned = time.monotonic_ns()
    cost.persist(folder/'api.json', result)
    if not result['task_complete']:
        raise ValueError('registered ordinary task ended ' + str(result['outcome']))
    binding = result['binding']
    cap = service.catalog.capability(binding, result['object_sha256'])
    artifact = client/'consumer.tar'
    downloaded = cost.client([ART/'services/consumer.py', '--host', endpoint.endpoint[0], '--port',
                              endpoint.endpoint[1], '--output', artifact], stdin=json.dumps(cap))
    business, _ = cost.recipient(client, 'reconciliation', binding['generation'], result['object_sha256'],
                                 None, instance, [])
    observation = dict(submitted_ns=submitted, returned_ns=returned, download=downloaded, business=business)
    return result, observation


def finish(service, result, observation, client, folder):
    generation = result['binding']['generation']
    phase = Path(result['folder'])/'public'
    await_retirement(phase)
    for name in ('lifecycle', 'retirement'):
        cost.persist(folder/(name+'.json'), cost.rows(phase/(name+'.jsonl')))
    shutil.copyfile(client/'consumer.tar', folder/'consumer.tar')
    shutil.copyfile(client/'business/business.sqlite', folder/'business.sqlite')
    collected = service.collect(generation, retention_seconds=0)
    summary = Path(collected['summary_retained'])
    shutil.copyfile(summary, folder/'terminal-summary.json')
    shutil.copyfile(summary.with_suffix('.tar.gz'), folder/'audit.tar.gz')
    if cost.digest(folder/'audit.tar.gz') != collected['audit_sha256']:
        raise ValueError('collected generation does not match the archive')
    cost.persist(folder/'outcome.json', observation)


def pair(card, folder, working, cache, bundle, instances):
    service = cost.ExecutionService(working/'service', bundle, runtime_cache=cache.root, retirement=card['mode'])
    service.cache = cache
    jobs = []
    for index in (1, 2):
        (folder/str(index)).mkdir()
    with cost.ConsumerEndpoint(service.catalog) as endpoint:
        offered = time.monotonic_ns()
        wall_ns = time.time_ns()
        deadline = wall_ns // 10**9 + 180
        cost.persist(folder/'offer.json', dict(monotonic_ns=offered, wall_ns=wall_ns, expires_unix=deadline))
        first = deliver(service, endpoint, instances[INSTANCES[0]], cost.WORKER_UID, deadline,
                        working/'client1', folder/'1')
        jobs.append(first)
        # B arrives as soon as A's business consumer returns. A's approved
        # UID remains unavailable until the public retirement interface succeeds.
        second_offered = first[1]['business']['end_ns']
        check = time.monotonic_ns()
        if card['slots'] == 1:
            await_retirement(Path(first[0]['folder'])/'public')
        ready = time.monotonic_ns()
        second = deliver(service, endpoint, instances[INSTANCES[1]], cost.WORKER_UID + card['slots'] - 1,
                         deadline, working/'client2', folder/'2')
        jobs.append(second)
        cost.persist(folder/'dispatch.json', dict(second_offer_ns=second_offered, availability_begin_ns=check,
                                                 availability_end_ns=ready))
    for number, (result, observation) in enumerate(jobs, 1):
        finish(service, result, observation, working/f'client{number}', folder/str(number))


def run(output, pilot):
    if cost.verify_version() != FREEZE:
        raise ValueError('production freeze differs')
    reference = cost.read(cost.PLAN)
    fixture = ART/reference['fixture']
    instances = cost.read(fixture)['instances']
    bundle = ART/reference['bundle']
    output.mkdir(mode=0o700)
    deck = schedule(pilot)
    plan = dict(freeze_sha256=FREEZE, fixture_sha256=cost.digest(fixture), instances=list(INSTANCES),
                pilot=pilot, seed=SEED, schedule=deck, entry='native', policy='Full', temperature='warm',
                uids=[cost.WORKER_UID, cost.WORKER_UID + 1], execution_seconds=60, authorization_seconds=180,
                retirement_term='fenced-handoff', cache='prewarmed RuntimeCache instance shared across both jobs and all arms',
                measures=['first post', 'second offer to submit', 'second submit to CREATED', 'CREATED to BOUND',
                          'BOUND to second post', 'pair offer to second post', 'exact retirement of both identities'],
                outcome='two independent consumer postings; no replacement',
                scope='Offer B when A posts. Compare the same UID after exact retirement and a distinct idle UID. '
                      'Both tasks inherit a common deadline fixed when the pair starts. Collect after both postings. '
                      'Report offer-to-post intervals, same-slot availability wait and actual kernel intervals. '
                      'This two-request workload measures response time, not sustained throughput.')
    cost.persist(output/'plan.json', plan)
    shutil.copyfile(__file__, output/'driver.py')
    driver_sha = cost.digest(Path(__file__))
    cost.persist(output/'registration.json', dict(driver_sha256=driver_sha, plan_sha256=cost.digest(output/'plan.json'),
        start_ns=time.monotonic_ns(), wall_ns=time.time_ns(), kernel=os.uname().release,
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='ps-successive-', dir='/var/tmp') as base:
            cache = cost.RuntimeCache(base/'warm')
            cache.acquire(bundle, cost.tool_paths(instances[INSTANCES[0]]))
            for index, card in enumerate(deck, 1):
                folder = output/f'{index:04}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json', card)
                with cost.workspace(prefix='pair-', dir=base) as working:
                    try:
                        pair(card, folder, working, cache, bundle, instances)
                    except Exception as exc:
                        cost.persist(folder/'failure.json', dict(error=repr(exc), working=str(working)))
                        raise
                if pilot or index % 4 == 0:
                    print(f'{index}/{len(deck)} pairs completed', flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or cost.digest(Path(__file__)) != driver_sha:
        raise ValueError('subject or registered driver changed during the study')
    cost.persist(output/'evidence-hashes.json', {str(p.relative_to(output)): cost.digest(p)
                                                for p in sorted(output.rglob('*')) if p.is_file()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
