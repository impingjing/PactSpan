"""Observe service-file reads and final publication in the same ordinary Nginx generation."""
import argparse
import os
from pathlib import Path
import shutil
import threading
import time

from run_service_fixture_reads import ART, SUPPORT, TRACER, SENSOR, cost, observe, observe_inodes
from run_validator_delivery import FREEZE, trial


def run(output):
    if cost.verify_version() != FREEZE:
        raise ValueError('production freeze differs')
    reference = cost.read(cost.PLAN)
    fixture = ART / reference['fixture']
    bundle = ART / reference['bundle']
    instances = cost.read(fixture)['instances']
    cards = []
    for block in (1, 2):
        for index, name in enumerate(('configuration-h00', 'configuration-h01')):
            arms = ('host', 'validator') if (block + index) % 2 else ('validator', 'host')
            for arm in arms:
                cards.append(dict(cohort='availability', block=block, instance=name, temperature='warm',
                                  witness='delayed', arm=arm))
    output.mkdir(mode=0o700)
    cost.persist(output/'plan.json', dict(freeze_sha256=FREEZE, fixture_sha256=cost.digest(fixture),
        schedule=cards, worker_budget_s=60, original_release_s=180,
        scope='Record completed reads on the two scoped synthetic service files throughout each job, using the '
        'registered kernel probe. Match their process and time to the actual service and first publication check; '
        'retain the ordinary delayed-witness recipient reads and independent TLS deployment. No replacement.'))
    sources = (Path(__file__), SUPPORT/'run_service_fixture_reads.py', SUPPORT/'run_retirement_callbacks.py',
               SUPPORT/'run_validator_delivery.py', SUPPORT/'validator_only_delivery.py', SENSOR)
    for source in sources:
        shutil.copyfile(source, output/source.name)
    registered = {s.name: cost.digest(s) for s in sources}
    cost.persist(output/'registration.json', dict(plan_sha256=cost.digest(output/'plan.json'), sources=registered,
        start_ns=time.monotonic_ns(), utc_ns=time.time_ns(), kernel=os.uname().release,
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), tracer_sha256=cost.digest(TRACER)))
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-validator-reads-', dir='/var/tmp') as working:
            cache = cost.RuntimeCache(working/'warm')
            tools = cost.tool_paths(instances[cards[0]['instance']])
            cache.acquire(bundle, tools)
            for index, card in enumerate(cards, 1):
                folder = output/f'{index:04}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json', card)
                instance = instances[card['instance']]
                package = cost.allowed_package(bundle, tools, instance)
                with cost.workspace(dir=working, prefix='job-') as work:
                    job = work/'client'
                    job.mkdir(mode=0o755)
                    scope = work.stat()
                    dev = os.major(scope.st_dev) << 20 | os.minor(scope.st_dev)
                    prefix = f'#define FIXTURE_DIR_DEV {dev}\n#define FIXTURE_DIR_INO {scope.st_ino}\n'
                    cost.persist(folder/'scope.json', dict(device=scope.st_dev, inode=scope.st_ino))
                    probe = folder/'probe.bt'
                    probe.write_bytes(prefix.encode() + (output/SENSOR.name).read_bytes())
                    stop = threading.Event()
                    watcher = threading.Thread(target=observe_inodes, args=(work, True, stop, folder/'inodes.json'))
                    try:
                        with observe(folder/'observer', probe):
                            watcher.start()
                            try:
                                row = trial(card, folder, job, cache, bundle, instance, tools, package)
                            finally:
                                stop.set()
                                watcher.join()
                        if not (folder/'inodes.json').is_file():
                            raise ValueError('no independent file identity observation')
                        cost.persist(folder/'outcome.json', row)
                    except Exception as exc:
                        cost.persist(folder/'observation-error.json', dict(error=type(exc).__name__, reason=str(exc)))
                        raise
                print(index, card['instance'], card['arm'], row['business']['result']['status'], flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or registered != {s.name: cost.digest(s) for s in sources}:
        raise ValueError('subject or instrumentation changed during enrollment')
    cost.persist(output/'evidence-hashes.json', {str(p.relative_to(output)): cost.digest(p)
                                                for p in sorted(output.rglob('*')) if p.is_file()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    run(parser.parse_args().output.resolve())
