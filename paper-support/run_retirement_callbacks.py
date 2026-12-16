"""Trace kernel disposal of the frozen service's programs during ordinary warm jobs."""
import argparse
from contextlib import contextmanager, nullcontext
from itertools import groupby, product
import os
from pathlib import Path
import random
import shutil
import signal
import subprocess
import sys
import time

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
sys.path.insert(0, str(ART / 'experiments'))
import final_service_cost as cost

VERSION = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
SENSOR = SUPPORT / 'retirement_callbacks.bt'
TRACER = Path('/usr/bin/bpftrace')
SEED = 221126


def schedule(pilot):
    randomizer = random.Random(SEED)
    schedule_rows = []
    first = ['on'] if pilot else ['on', 'off'] * 15
    randomizer.shuffle(first)
    for block, first_arm in enumerate(first, 1):
        cards = [('reconciliation-h00', 'async')] if pilot else list(product(
            ('configuration-h00', 'reconciliation-h00'), ('sync', 'async')))
        randomizer.shuffle(cards)
        for arm in (first_arm, 'off' if first_arm == 'on' else 'on'):
            for instance, mode in cards:
                schedule_rows.append({'instance': instance, 'configuration': 'full-native-' + mode,
                                      'temperature': 'warm', 'block': block, 'observer': arm})
    return schedule_rows


@contextmanager
def observe(root, sensor):
    root.mkdir()
    lines = root / 'kernel-events.txt'
    with lines.open('xb') as out, (root / 'tracer-stderr.txt').open('xb') as err:
        started = time.monotonic_ns()
        process = subprocess.Popen([TRACER, '-q', '-B', 'line', sensor],
                                   stdout=out, stderr=err, stdin=subprocess.DEVNULL)
        state = {'launch_ns': started, 'pid': process.pid}
        try:
            while b' begin\n' not in lines.read_bytes():
                if process.poll() is not None or time.monotonic_ns() - started > 30_000_000_000:
                    raise RuntimeError('kernel observer startup failed; see tracer-stderr.txt')
                time.sleep(.025)
            state['ready_ns'] = time.monotonic_ns()
            yield process
        finally:
            state['stop_request_ns'] = time.monotonic_ns()
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                state['exit_code'] = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                state['exit_code'] = process.wait()
                raise
            finally:
                state['reaped_ns'] = time.monotonic_ns()
                cost.persist(root / 'observer.json', state)
    if state['exit_code'] != 0:
        raise RuntimeError('kernel observer did not shut down cleanly')


def run(root, pilot):
    if cost.verify_version() != VERSION:
        raise ValueError('production freeze differs')
    root.mkdir()
    for path in (Path(__file__), SENSOR):
        shutil.copyfile(path, root / path.name)
    reference = cost.read(cost.PLAN)
    data = cost.read(ART / reference['fixture'])['instances']
    bundle = ART / reference['bundle']
    plan = {'pilot': pilot, 'schedule_seed': SEED, 'schedule': schedule(pilot),
            'reference_plan_sha256': cost.digest(cost.PLAN), 'fixture_sha256': cost.digest(ART / reference['fixture']),
            'population': 'Ordinary Full/native jobs, identical warm inputs and unmodified fixed-choice recipient procedure.',
            'measurement': 'Join kernel unload notifications and link release to all signed per-generation program IDs and names on this boot. '
                           'Measure the wall-clock union of traced RCU synchronization calls nested on the releasing threads, '
                           'clipped to RETIRING through RETIRED. Measure union by RCU flavor, time from last unload to '
                           'the first all-absent query, and whether release intervals for different programs overlap. '
                           'Report enrollment, any missing events, median, quartiles, P95 and P99 by application and mode. '
                           'Pair observer-on minus observer-off retirement and service return within block and workload. '
                           'Keep order fixed within a pair, balancing which observation arm runs first across blocks.',
            'scope': 'Synchronous call duration includes scheduler delay. A wall-clock union measures time with at least one active wait. '
                     'Instrumented jobs are separate from the original performance campaign; no jobs are replaced.'}
    cost.persist(root / 'plan.json', plan)
    release = os.uname().release
    registered = {'registered_unix_ns': time.time_ns(), 'freeze_sha256': VERSION,
                  'plan_sha256': cost.digest(root / 'plan.json'), 'driver_sha256': cost.digest(Path(__file__)),
                  'sensor_sha256': cost.digest(SENSOR), 'kernel_release': release,
                  'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                  'kernel_signature': Path('/proc/version_signature').read_text().strip(),
                  'kernel_config_sha256': cost.digest(Path('/boot/config-' + release)),
                  'kernel_btf_sha256': cost.digest(Path('/sys/kernel/btf/vmlinux')), 'bpftrace_sha256': cost.digest(TRACER),
                  'bpftrace_version': subprocess.check_output([TRACER, '--version'], text=True).strip()}
    cost.persist(root / 'registration.json', registered)
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-kernel-retirement-', dir='/var/tmp') as work:
            hot = cost.RuntimeCache(work / 'warm')
            services = {}
            for instance in sorted({item['instance'] for item in plan['schedule']}):
                hot.acquire(bundle, cost.tool_paths(data[instance]))
            observers = root / 'observers'
            observers.mkdir()
            deck = enumerate(plan['schedule'], 1)
            for (block, arm), batch in groupby(deck, lambda pair: (pair[1]['block'], pair[1]['observer'])):
                window = observe(observers / f'{block:03}', root / SENSOR.name) if arm == 'on' else nullcontext()
                with window as observer:
                    for index, item in batch:
                        if observer is not None and observer.poll() is not None:
                            raise RuntimeError('observer exited before the enrolled task')
                        mode = item['configuration'].rsplit('-', 1)[1]
                        if mode not in services:
                            services[mode] = cost.ExecutionService(work / mode, bundle, retirement=mode)
                        sample(index, item, services[mode], data[item['instance']], hot, work, root)
                        print(f"{index}/{len(plan['schedule'])} {item['instance']} {mode} {arm}", flush=True)
    finally:
        os.close(lock)
    if (cost.verify_version() != VERSION or registered['driver_sha256'] != cost.digest(Path(__file__))
            or registered['sensor_sha256'] != cost.digest(SENSOR)):
        raise ValueError('production or instrumentation changed during measurement')
    inventory = {str(p.relative_to(root)): cost.digest(p) for p in sorted(root.rglob('*')) if p.is_file()}
    cost.persist(root / 'evidence-hashes.json', inventory)


def sample(index, item, service, instance, hot, work, root):
    folder = root / f'{index:04}'
    folder.mkdir()
    cost.persist(folder / 'enrolled.json', item | {'freeze_sha256': VERSION})
    client = work / f'client-{index:04}'
    client.mkdir(mode=0o755)
    os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    try:
        row = cost.managed(item, service, instance, client, hot, folder)
        if row['cache_cold']:
            raise ValueError('warm runtime cache missed')
        shutil.copyfile(client / 'consumer.tar', folder / 'consumer.tar')
        if instance['application'] == 'reconciliation':
            shutil.copyfile(client / 'business/business.sqlite', folder / 'business.sqlite')
    except Exception as exc:
        cost.persist(folder / 'outcome.json', item | {'status': 'failed', 'error': repr(exc)})
        raise
    cost.persist(folder / 'outcome.json', item | row | {'status': 'completed'})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
