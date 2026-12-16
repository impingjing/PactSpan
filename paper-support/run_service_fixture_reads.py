"""Measure which roles read the disposable service TLS fixture during ordinary Nginx jobs."""
import argparse
from itertools import product
import os
from pathlib import Path
import random
import shutil
import stat
import threading
import time

from run_retirement_callbacks import ART, SUPPORT, TRACER, VERSION, cost, observe


SENSOR = SUPPORT / 'service_fixture_reads.bt'
FIXTURE = ART / 'records/r6-heldout-instances-20261111.json'
APPS = ('configuration-h00', 'configuration-h01')
ARMS = ('host-native', 'admission-native', 'full-native-async', 'full-mcp-async',
        'compact-native-async', 'compact-mcp-async')


def schedule(pilot):
    cards = list(product(APPS, ARMS)) if not pilot else [(APPS[0], ARMS[0]), (APPS[1], ARMS[-1])]
    random.Random(20261122).shuffle(cards)
    return [dict(instance=app, configuration=arm, block=1, temperature='warm') for app, arm in cards]


def observe_inodes(work, direct, stop, evidence):
    while not stop.is_set():
        candidates = [work / 'client/direct/service-test'] if direct else (work / 'service/tasks').glob('*/service-test')
        for service in candidates:
            files = {}
            for role, relative in [('setup', 'server.key'), ('live', 'live/server.key')]:
                try:
                    v = (service / relative).lstat()
                except FileNotFoundError:
                    break
                files[role] = dict(inode=v.st_ino, device=v.st_dev, uid=v.st_uid, mode=stat.S_IMODE(v.st_mode),
                                   regular=stat.S_ISREG(v.st_mode), size=v.st_size)
            if (set(files) == {'setup', 'live'} and files['live']['uid'] > 0
                    and files['setup']['size'] == files['live']['size'] > 0):
                cost.persist(evidence, dict(time_ns=time.monotonic_ns(), service=str(service.relative_to(work)), files=files))
                return
        stop.wait(.01)


def run_case(folder, work, card, instance, bundle, cache, sensor):
    direct = card['configuration'] in cost.DIRECT
    client = work / 'client'
    client.mkdir(mode=0o755)
    os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    directory = work.stat()
    device = os.major(directory.st_dev) << 20 | os.minor(directory.st_dev)
    prefix = f'#define FIXTURE_DIR_DEV {device}\n#define FIXTURE_DIR_INO {directory.st_ino}\n'
    probe = folder / 'probe.bt'
    probe.write_bytes(prefix.encode() + sensor.read_bytes())
    cost.persist(folder / 'scope.json', dict(device=directory.st_dev, inode=directory.st_ino))
    stop = threading.Event()
    watcher = threading.Thread(target=observe_inodes, args=(work, direct, stop, folder/'inodes.json'))
    with observe(folder/'observer', probe) as tracer:
        watcher.start()
        try:
            if direct:
                tools = cost.tool_paths(instance)
                package = cost.allowed_package(bundle, tools, instance)
                result = cost.unmanaged(card, cache, bundle, instance, tools, package, client, folder)
            else:
                kind = cost.StaticBrokerService if card['configuration'].startswith('compact-') else cost.ExecutionService
                service = kind(work/'service', bundle, retirement='async')
                result = cost.managed(card, service, instance, client, cache, folder)
                summary = Path(result['collected']['summary_retained'])
                archive = summary.with_suffix('.tar.gz')
                metadata = archive.stat()
                cost.persist(folder/'audit-access.json', dict(uid=metadata.st_uid, mode=stat.S_IMODE(metadata.st_mode),
                    regular=stat.S_ISREG(metadata.st_mode), sha256=cost.digest(archive),
                    relative=str(archive.relative_to(work))))
            shutil.copyfile(client / 'consumer.tar', folder / 'consumer.tar')
            cost.persist(folder/'outcome.json', card | result | {'status': 'completed'})
            if tracer.poll() is not None:
                raise RuntimeError('observer exited during the enrolled job')
        finally:
            stop.set()
            watcher.join()
    if not (folder/'inodes.json').is_file():
        raise ValueError('the file metadata observer missed the synthetic fixture')


def run(root, pilot):
    if cost.verify_version() != VERSION:
        raise ValueError('frozen subject differs')
    root.mkdir(mode=0o700)
    reference = cost.read(cost.PLAN)
    if ART/reference['fixture'] != FIXTURE:
        raise ValueError('enrolled Nginx source changed')
    data = cost.read(FIXTURE)['instances']
    bundle = ART / reference['bundle']
    cards = schedule(pilot)
    cost.persist(root/'plan.json', dict(freeze_sha256=VERSION, fixture_sha256=cost.digest(FIXTURE), pilot=pilot,
        schedule=cards, observation='Positive vfs_read returns on the two synthetic Nginx service key inodes. '
        'Register the private experiment directory before resource creation. Join reader identities to service TLS '
        'receipts, the actual worker UID, and the independently deployed archive. For managed calls also compare '
        'collection-time reads, catalog archive mode and member inventory with the consumer archive. '
        'No key bytes are collected by the sensor. '
        'This observes ordinary reads through one kernel interface. No replacement runs or attack-rate inference.'))
    shutil.copyfile(__file__, root/'driver.py')
    shutil.copyfile(SENSOR, root/SENSOR.name)
    cost.persist(root/'registration.json', dict(time_ns=time.monotonic_ns(), utc_ns=time.time_ns(),
        plan_sha256=cost.digest(root/'plan.json'), driver_sha256=cost.digest(root/'driver.py'),
        sensor_sha256=cost.digest(root/SENSOR.name), observer_helper_sha256=cost.digest(SUPPORT/'run_retirement_callbacks.py'),
        tracer_sha256=cost.digest(TRACER), kernel=os.uname().release,
        btf_sha256=cost.digest(Path('/sys/kernel/btf/vmlinux')), boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-service-fixture-', dir='/var/tmp') as base:
            hot = cost.RuntimeCache(base/'cache')
            hot.acquire(bundle, cost.tool_paths(data[APPS[0]]))
            for i, card in enumerate(cards, 1):
                folder = root/f'{i:04}'
                folder.mkdir(mode=0o700)
                cost.persist(folder/'enrolled.json', card | {'freeze_sha256': VERSION})
                work = base/f'case-{i:04}'
                work.mkdir(mode=0o711)
                try:
                    run_case(folder, work, card, data[card['instance']], bundle, hot, root/SENSOR.name)
                except Exception as exc:
                    cost.persist(folder/'observation-error.json', {'type': type(exc).__name__, 'reason': str(exc)})
                    raise
                print(f"{i}/{len(cards)} {card['instance']} {card['configuration']}", flush=True)
    finally:
        os.close(lock)
    if (cost.verify_version() != VERSION or cost.digest(Path(__file__)) != cost.digest(root/'driver.py')
            or cost.digest(SENSOR) != cost.digest(root/SENSOR.name)):
        raise ValueError('workload or instrumentation changed')
    cost.persist(root/'evidence-hashes.json', {str(p.relative_to(root)):cost.digest(p)
                                              for p in sorted(root.rglob('*')) if p.is_file()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
