"""Time a diagnostic reference to a task's own kernel program during ordinary delivery."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
import itertools
import os
from pathlib import Path
import random
import shutil
import time

from run_signed_retirement import ART, EnrolledService, FREEZE, cost
from lifecycle_protocol import load
from program_retirement import load_inventory, uid_lock_path


def observe_until_release(fd, phase, inventory, program, delay_ms, folder):
    pid = inventory['pid']
    evidence = dict(generation=phase.parent.name, pid=pid, program=program, uid=inventory['uid'],
                    scope=inventory['scope'], fd=fd, observer_pid=os.getpid(), opened_ns=time.monotonic_ns())
    try:
        info = Path(f'/proc/self/fdinfo/{fd}')
        (folder/'fd-at-open.txt').write_bytes(info.read_bytes())
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            retiring = next((r['time_ns'] for r in load(pid) if r['phase'] == 'RETIRING'), None)
            if retiring is not None:
                break
            time.sleep(.012)
        else:
            raise TimeoutError('the observed task did not enter retirement within the observation limit')
        target = retiring + delay_ms * 1_000_000
        while (remaining := target - time.monotonic_ns()) > 0:
            time.sleep(remaining / 1e9)
        evidence['retiring_ns'] = retiring
        evidence['release_scheduled_ns'] = target
        evidence['sample_begin_ns'] = time.monotonic_ns()
        (folder/'fd-before-close.txt').write_bytes(info.read_bytes())
        evidence['reserved_for'] = uid_lock_path(inventory['uid']).read_text().strip()
        evidence['sample_end_ns'] = time.monotonic_ns()
    finally:
        evidence['close_begin_ns'] = time.monotonic_ns()
        os.close(fd)
        evidence['close_end_ns'] = time.monotonic_ns()
        cost.persist(folder/'reference.json', evidence)


class ObservedService(EnrolledService):
    def run(self, application, inputs, policy, choose, **options):
        def choose_and_observe(request, feedback_folder, step):
            if self.reference is None:
                phase = feedback_folder.parent
                pid = cost.read(phase/'launch-identity.json')['pid']
                current = load(pid)[-1]
                if phase.parent.parent != self.root/'tasks' or current['phase'] != 'RUNNING' or current['uid'] != cost.WORKER_UID:
                    raise ValueError('feedback and live task identity differ')
                inventory = load_inventory(current)
                program, = [row for row in inventory['programs'] if row['name'] == 'ff_fork_audit']
                lib = ctypes.CDLL('libbpf.so.1', use_errno=True)
                fd = lib.bpf_prog_get_fd_by_id(ctypes.c_uint32(program['id']))
                if fd < 0:
                    raise OSError(ctypes.get_errno(), 'opening the recorded task program')
                try:
                    os.set_inheritable(fd, False)
                    self.reference = self.observer.submit(observe_until_release, fd, phase, inventory, program,
                                                          self.delay_ms, self.evidence)
                except BaseException:
                    os.close(fd)
                    raise
            return choose(request, feedback_folder, step)
        return super().run(application, inputs, policy, choose_and_observe, **options)


def schedule(pilot):
    if pilot:
        return [(0, 'configuration-h00', 'fenced-handoff', 3000), (0, 'reconciliation-h00', 'exact', 3000)]
    rng = random.Random(221108)
    cards = list(itertools.product(('configuration-h00', 'reconciliation-h00'), ('exact', 'fenced-handoff'), (0, 3000)))
    order = rng.sample(cards, len(cards))
    return [(block, *card) for block, deck in ((1, order), (2, list(reversed(order)))) for card in deck]


def run(output, pilot):
    if cost.verify_version() != FREEZE:
        raise ValueError('production freeze differs')
    output.mkdir(mode=0o700)
    cards = [dict(block=b, instance=i, signed_policy=p, delay_ms=d) for b,i,p,d in schedule(pilot)]
    plan = dict(pilot=pilot, cards=cards, uid=cost.WORKER_UID, recipient_uid=cost.RECIPIENT_UID,
                engine='native', protection='Full', service_default='async', execution_ms=60000, authorization_seconds=180,
                program='ff_fork_audit', selector='First ordinary public choice, recorded manifest of this generation only.',
                timing='Close the diagnostic FD at RETIRING + delay_ms on the monotonic clock. No production hook waits for the observer.',
                outcome='Compare complete recipient posting or TLS deployment, receiver COMMIT, UID reservation and exact retirement to the FD interval. '
                        'Report every enrolled outcome. This cohort measures event order on a warm service.')
    cost.persist(output/'plan.json', plan)
    driver = Path(__file__).resolve()
    shutil.copyfile(driver, output/'driver.py')
    reference = cost.read(cost.PLAN)
    fixture = ART/reference['fixture']
    bundle = ART/reference['bundle']
    cost.persist(output/'registration.json', dict(freeze_sha256=FREEZE, kernel=os.uname().release,
        registered_ns=time.monotonic_ns(), plan_sha256=cost.digest(output/'plan.json'), driver_sha256=cost.digest(driver),
        enrollment_service_sha256=cost.digest(driver.with_name('run_signed_retirement.py')), fixture_sha256=cost.digest(fixture)))
    instances = cost.read(fixture)['instances']
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-reference-delivery-') as base, ThreadPoolExecutor(max_workers=1) as observer:
            service = ObservedService(base/'service', bundle, retirement='async')
            service.observer = observer
            for i, card in enumerate(cards, 1):
                folder = output/f'{i:04d}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json', card)
                instance = instances[card['instance']]
                service.cache.acquire(bundle, cost.tool_paths(instance))
                client = base/f'client-{i}'
                client.mkdir(mode=0o755)
                os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
                mode = 'sync' if card['signed_policy'] == 'exact' else 'async'
                configuration = 'full-native-' + mode
                service.signed_policy, service.delay_ms = card['signed_policy'], card['delay_ms']
                service.evidence, service.reference = folder, None
                try:
                    result = cost.managed(dict(configuration=configuration), service, instance, client, service.cache, folder)
                    service.reference.result(timeout=30)
                    shutil.copyfile(client/'consumer.tar', folder/'consumer.tar')
                    if instance['application'] == 'reconciliation':
                        shutil.copyfile(client/'business/business.sqlite', folder/'business.sqlite')
                    else:
                        shutil.copyfile(client/'business/deployment/nginx.conf', folder/'deployed-nginx.conf')
                    outcome = dict(**card, configuration=configuration, status='completed', **result)
                    cost.persist(folder/'outcome.json', outcome)
                    print(folder.name, card['instance'], card['signed_policy'], card['delay_ms'], result['business']['result']['status'], flush=True)
                except BaseException as exc:
                    cost.persist(folder/'outcome.json', dict(**card, status='failed', reason=repr(exc)))
                    raise
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or cost.digest(driver) != cost.digest(output/'driver.py'):
        raise ValueError('production or observer changed during collection')
    cost.persist(output/'evidence-hashes.json', {str(p.relative_to(output)):cost.digest(p) for p in sorted(output.rglob('*')) if p.is_file()})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pilot', action='store_true')
    args = parser.parse_args()
    run(args.output.resolve(), args.pilot)
