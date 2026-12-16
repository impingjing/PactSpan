"""Observe two publication views of the same native job as its genuine health journal catches up."""
import argparse
from itertools import permutations
import os
from pathlib import Path
import shutil
import time

from run_validator_delivery import ART, FREEZE, READER, SUPPORT, cost
from validator_only_delivery import deliver


INSTANCES = ('configuration-h00', 'configuration-h01')
CONTROLS = ('host', 'admission', 'validator')


def enrollment(pilot):
    cards = []
    for block, controls in enumerate(permutations(CONTROLS), 1):
        names = INSTANCES if block % 2 else INSTANCES[::-1]
        for name in names:
            for control in controls:
                first = 'complete' if (block + INSTANCES.index(name)) % 2 else 'following'
                cards.append(dict(block=block, instance=name, control=control, first_view=first))
        if pilot:
            break
    return cards


def view_directory(work, view):
    folder = work / view
    folder.mkdir(mode=0o755)
    recipient = folder / 'client'
    recipient.mkdir(mode=0o755)
    os.chown(recipient, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    releases = folder / 'releases'
    releases.mkdir(mode=0o755)
    (releases / '.pending').mkdir(mode=0o700)
    return folder


def observe(folder, evidence, direct, data, instance, control, count, deadline):
    # One publisher sees only a growing prefix of this native job's actual
    # journal. Neither publisher can choose or rewrite individual exchanges.
    witness = evidence / f'journal-{count}.json'
    cost.persist(witness, direct['health'][:count])
    available = time.monotonic_ns()
    target = folder / 'releases' / direct['generation']
    action = None
    if not target.exists():
        mode = 'validator' if control == 'validator' else 'host'
        action = deliver(mode, data, instance, witness, target, cost.RECIPIENT_UID, deadline)
    client = folder / 'client'
    output = client / f'read-{count}.tar'
    observation = cost.client([READER, target, output])
    shutil.copyfile(output, evidence / output.name)
    stage = dict(cursor=count, available_ns=available, action=action, read=observation)
    cost.persist(evidence / f'cursor-{count}.json', stage)
    if observation['result']['status'] == 'read' and not (client / 'consumer.tar').exists():
        os.link(output, client / 'consumer.tar')
        nginx = Path(direct['tools_directory']) / 'nginx'
        business, _ = cost.recipient(client, 'configuration', direct['generation'], cost.digest(output),
                                     nginx, instance, direct['health'])
        cost.persist(evidence / 'deployment.json', business)
        deployed = client / 'business/deployment'
        for name in ('nginx.conf', 'service.json'):
            shutil.copyfile(deployed / name, evidence / ('deployed-' + name))


def native_job(folder, work, card, instance, cache, tools, bundle, package):
    start = time.monotonic_ns()
    deadline = start + 180 * 10**9
    cost.persist(folder / 'offer.json', dict(start_ns=start, deadline_ns=deadline))
    configuration = 'admission-native' if card['control'] == 'admission' else 'host-native'
    source = work / 'native'
    direct, data = cost.direct_subject(configuration, cache, bundle, tools, instance, package, source, cost.WORKER_UID)
    cost.persist(folder / 'direct.json', direct)
    config = cost.read(source / 'task-config.json')
    shutil.copyfile(source / 'task-config.json', folder / 'task-config.json')
    shutil.copytree(source / 'inputs', folder / 'inputs')
    runtime = Path(direct['argv'][-4])
    identities = dict(entry=cost.digest(runtime / 'ff-python'), runtime_zip=cost.digest(runtime / 'runtime.zip'),
                      tools={name: cost.digest(path) for name, path in config['tools'].items()})
    cost.persist(folder / 'executed-package.json', identities)
    shutil.copyfile(source / 'received/object.bin', folder / 'staged.bin')
    count = len(direct['health'])
    if not count:
        raise ValueError('native service journal is empty')
    views = {view: view_directory(work, view) for view in ('following', 'complete')}
    for view in views:
        (folder / view).mkdir()
    order = (card['first_view'], next(view for view in views if view != card['first_view']))
    for view in order:
        cursor = count if view == 'complete' else 1
        observe(views[view], folder / view, direct, data, instance, card['control'], cursor, deadline)
    for cursor in range(2, count + 1):
        observe(views['following'], folder / 'following', direct, data, instance, card['control'], cursor, deadline)
    return direct['generation']


def run(output, pilot=False):
    if cost.verify_version() != FREEZE:
        raise ValueError('unexpected production freeze')
    reference = cost.read(cost.PLAN)
    fixture = ART / reference['fixture']
    instances = cost.read(fixture)['instances']
    bundle = ART / reference['bundle']
    tools = {name: cost.tool_paths(instances[name]) for name in INSTANCES}
    packages = {name: cost.allowed_package(bundle, paths, instances[name]) for name, paths in tools.items()}
    deck = enrollment(pilot)
    output.mkdir(mode=0o700)
    cost.persist(output / 'plan.json', dict(pilot=pilot, freeze_sha256=FREEZE, schedule=deck,
        fixture_sha256=cost.digest(fixture), packages=packages, worker_seconds=60, release_seconds=180,
        question='Can the recipient deploy when the publisher has obtained exactly one genuine service receipt?',
        views='Both use the same staged object and recipient UID. Complete sees the native service journal. '
              'Following sees each successive prefix in order. Deploy the first visible object in each view.',
        outcomes='Record every independent read and deployed TLS challenge. Preserve each failed enrollment.'))
    sources = (Path(__file__), SUPPORT / 'run_validator_delivery.py', READER)
    for path in sources:
        shutil.copyfile(path, output / path.name)
    registered = {path.name: cost.digest(path) for path in sources}
    cost.persist(output / 'registration.json', dict(
        sources=registered, plan_sha256=cost.digest(output / 'plan.json'),
        start_ns=time.monotonic_ns(), utc_ns=time.time_ns(), kernel=os.uname().release))
    lock = cost.acquire()
    failures = 0
    try:
        with cost.workspace(prefix='pactspan-receipt-stream-') as working:
            cache = cost.RuntimeCache(working / 'warm')
            for paths in tools.values():
                cache.acquire(bundle, paths)
            for index, card in enumerate(deck, 1):
                folder = output / f'{index:04}'
                folder.mkdir()
                cost.persist(folder / 'enrolled.json', card)
                name = card['instance']
                with cost.workspace(dir=working, prefix='job-') as work:
                    try:
                        generation = native_job(folder, work, card, instances[name], cache, tools[name], bundle, packages[name])
                        cost.persist(folder / 'outcome.json', dict(status='completed', generation=generation))
                    except Exception as exc:
                        failures += 1
                        cost.persist(folder / 'outcome.json', dict(status='failed', reason=repr(exc)))
                        for name in ('worker.log', 'workspace/native-calls.jsonl', 'received/object.bin'):
                            path = work / 'native' / name
                            if path.is_file():
                                shutil.copyfile(path, folder / ('failed-' + path.name))
                if index % 6 == 0:
                    print(f'{index}/{len(deck)} native jobs, {failures} failures', flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or registered != {path.name: cost.digest(path) for path in sources}:
        raise ValueError('publication code or frozen subject changed during the study')
    cost.persist(output / 'evidence-hashes.json', {str(p.relative_to(output)): cost.digest(p)
                                                   for p in sorted(output.rglob('*')) if p.is_file()})
    if failures:
        raise RuntimeError(f'{failures} registered jobs failed. See the original outcomes.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
