"""Observe an ordinary Nginx upload across an operator stop of the direct worker session."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import errno
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import re
import select
import shutil
import signal
import stat
import sys
import threading
import time


HERE = Path(__file__).resolve()
INSTANCE = 'configuration-h00'
CONTROLS = ('host', 'validator', 'admission')
POINTS = ('frame_header', 'durable_object')
now = time.monotonic_ns


def recipient_read(job, generation, point):
    """The registered reader opens two named paths for this job's synthetic PUBLIC object."""
    if os.getuid() != 1001 or not re.fullmatch(r'[0-9a-f]{64}', generation) or point not in ('held', 'finished'):
        raise ValueError('unexpected recipient or observation')
    readings = {}
    for kind, path in [('release', job/'releases'/generation), ('stage', job/'native/received/object.bin')]:
        begin = now()
        try:
            with path.open('rb') as stream:
                data = stream.read()
            error = 0
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.EACCES):
                raise
            data, error = b'', exc.errno
        end = now()
        with (job/'client'/f'{point}-{kind}.bin').open('xb') as out:
            out.write(data)
        readings[kind] = dict(path=str(path), begin_ns=begin, end_ns=end, errno=error,
                              bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    print(json.dumps(dict(pid=os.getpid(), uid=os.getuid(), gid=os.getgid(), groups=os.getgroups(), opens=readings)))


def schedule(pilot):
    rng = random.Random(221122)
    cards = []
    conditions = list(itertools.product(CONTROLS, POINTS))
    for block in range(1, 2 if pilot else 3):
        for control, point in rng.sample(conditions, len(conditions)):
            decisions = ['stop', 'continue']
            if (conditions.index((control, point)) + block) % 2:
                decisions.reverse()
            cards.extend(dict(block=block, control=control, point=point, decision=d) for d in decisions)
    return cards


class ReceiptObservation:
    """Pause the real receiver thread at an existing synchronization call, without replacing it."""
    def __init__(self, cost, job, point):
        from flowfence.registry import ArtifactReceiver
        from native_cost_subject import feedback_loop
        self.job, self.point = job, point
        self.worker_entry = feedback_loop.__code__
        self.direct_entry = cost.direct_subject.__code__
        self.receiver_entry = ArtifactReceiver.run.__code__
        self.receiver_exit = ArtifactReceiver.__exit__.__code__
        self.event_call = (threading.Event.wait if point == 'frame_header' else threading.Event.set).__code__
        self.ready, self.resume = threading.Event(), threading.Event()
        self.worker = self.receiver = None
        self.shutdown_ns = None
        self.times = {}

    def profile(self, frame, event, arg):
        if event != 'call':
            return
        code = frame.f_code
        if code is self.worker_entry and frame.f_back.f_code is self.direct_entry:
            caller = frame.f_back.f_locals
            if caller['folder'] == self.job/'native':
                self.worker = frame.f_locals['process']
                self.service = caller['backend']
                self.generation = caller['generation']
                self.launch = dict(caller['events'])
                self.argv = list(caller['argv'])
        elif code is self.receiver_entry:
            receiver = frame.f_locals['self']
            if receiver.directory == self.job/'native/received':
                self.receiver = receiver
        elif code is self.receiver_exit and frame.f_locals['self'] is self.receiver:
            self.shutdown_ns = now()
        elif code is self.event_call and self.receiver is not None and not self.times:
            sync = self.receiver.release if self.point == 'frame_header' else self.receiver.staged
            if frame.f_locals['self'] is sync and frame.f_back.f_code is self.receiver_entry:
                self.times['held_ns'] = now()
                self.ready.set()
                if not self.resume.wait(8):
                    self.times['observer_timed_out'] = True
                self.times['receiver_stop_set_at_resume'] = self.receiver.stop.is_set()
                self.times['resumed_ns'] = now()


def process_handles(worker, directory, uid, stack):
    """Keep pidfds for the enrolled worker and its descendants while the upload awaits its reply."""
    pending, processes, handles = [worker.pid], [], []
    while pending:
        pid = pending.pop()
        proc = Path('/proc')/str(pid)
        fd = os.pidfd_open(pid)
        stack.callback(os.close, fd)
        cred = (proc/'status').read_text().splitlines()
        uids = list(map(int, next(s for s in cred if s.startswith('Uid:')).split()[1:]))
        ppid = int(next(s for s in cred if s.startswith('PPid:')).split()[1])
        if uids != [uid]*4 or os.getsid(pid) != worker.pid or os.getpgid(pid) != worker.pid:
            raise RuntimeError('process is outside the enrolled native session')
        if (proc/'cwd').resolve() != directory:
            raise RuntimeError('unexpected native working directory')
        children = [int(v) for p in (proc/'task').glob('*/children') for v in p.read_text().split()]
        pending.extend(children)
        processes.append(dict(pid=pid, ppid=ppid, uid=uid, session=worker.pid, children=children,
                              exe_sha256=hashlib.sha256((proc/'exe').read_bytes()).hexdigest()))
        handles.append(fd)
    if len(handles) < 2:
        raise RuntimeError('expected the live native uploader and its parent')
    return processes, handles


def stop_session(pids):
    wait = select.poll()
    for fd in pids:
        wait.register(fd, select.POLLIN)
    if wait.poll(0):
        raise RuntimeError('native processes already exited at the stop point')
    requested = now()
    # Pidfds bind these signals to the verified processes even if a numeric PID is reused.
    for fd in pids:
        signal.pidfd_send_signal(fd, signal.SIGTERM)
    remaining = set(pids)
    deadline = time.monotonic() + 2
    while remaining:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise TimeoutError('operator stop was not acknowledged by every pidfd')
        for fd, event in wait.poll(max(1, int(1000 * timeout))):
            if event & select.POLLIN:
                wait.unregister(fd)
                remaining.remove(fd)
    return dict(requested_ns=requested, exited_ns=now(), signal=int(signal.SIGTERM), exited_pidfds=len(pids))


def stored_object(path, out):
    """Independent store-side readback while the original recipient permissions still apply."""
    start = now()
    directory = path.parent.stat()
    meta = dict(begin_ns=start, directory_uid=directory.st_uid, directory_mode=stat.S_IMODE(directory.st_mode))
    try:
        with path.open('rb') as stream:
            info = os.fstat(stream.fileno())
            data = stream.read()
        meta.update(present=True, uid=info.st_uid, mode=stat.S_IMODE(info.st_mode), inode=info.st_ino)
    except FileNotFoundError:
        data = b''
        meta.update(present=False)
    meta.update(end_ns=now(), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
    out.write_bytes(data)
    return meta


def trial(cost, folder, job, card, instance, bundle, tools, cache, package):
    from validator_only_delivery import deliver

    client = job/'client'
    client.mkdir(mode=0o755)
    os.chown(client, cost.RECIPIENT_UID, cost.RECIPIENT_UID)
    releases = job/'releases'
    releases.mkdir(mode=0o755)
    (releases/'.pending').mkdir(mode=0o700)
    native = job/'native'
    staged = native/'received/object.bin'
    views = {}
    def observe(point):
        observation = cost.client([HERE, '--read', job, ctl.generation, point])
        for role in ('release', 'stage'):
            name = f'{point}-{role}.bin'
            shutil.copyfile(client/name, folder/name)
        views[point] = dict(reader=observation, store=stored_object(staged, folder/f'{point}-store.bin'))

    start = now()
    deadline = start + 180 * 10**9
    cost.persist(folder/'offer.json', dict(begin_ns=start, deadline_ns=deadline))
    conf = 'admission-native' if card['control'] == 'admission' else 'host-native'
    ctl = ReceiptObservation(cost, job, card['point'])
    previous = threading.getprofile()
    stopped = direct = offer = business = error = None
    with ThreadPoolExecutor(max_workers=1) as executor:
        threading.setprofile(ctl.profile)
        try:
            future = executor.submit(cost.direct_subject, conf, cache, bundle, tools, instance, package, native, cost.WORKER_UID)
            until = time.monotonic() + 60
            while not ctl.ready.wait(.02):
                if future.done():
                    future.result()
                    raise RuntimeError('subject returned without reaching the registered observation')
                if time.monotonic() >= until:
                    raise TimeoutError('native subject did not reach the enrolled point')
            if ctl.worker is None or ctl.receiver is None:
                raise RuntimeError('native session or receiver not observed')
            with ExitStack() as stack:
                members, handles = process_handles(ctl.worker, native/'workspace', cost.WORKER_UID, stack)
                before = dict(progress=dict(ctl.receiver.progress), expected=ctl.receiver.expected,
                              staged=ctl.receiver.staged.is_set(), receipt=ctl.receiver.receipt,
                              endpoint=list(ctl.receiver.endpoint))
                cost.persist(folder/'service-log.json', list(ctl.service.receipts))
                if card['decision'] == 'stop':
                    stopped = stop_session(handles)
                observe('held')
        finally:
            ctl.resume.set()
            threading.setprofile(previous)
        try:
            direct, data = future.result(timeout=65)
        except ValueError as exc:
            if stopped is None or str(exc) != 'native process failed' or ctl.worker.returncode != -signal.SIGTERM:
                raise
            error = str(exc)
    if direct is not None:
        if stopped is not None or direct['generation'] != ctl.generation:
            raise RuntimeError('worker disposition or generation differs')
        cost.persist(folder/'direct.json', direct)
        witness = folder/'witness.json'
        cost.persist(witness, direct['health'])
        mode = 'validator' if card['control'] == 'validator' else 'host'
        offer = deliver(mode, data, instance, witness, releases/ctl.generation, cost.RECIPIENT_UID, deadline)
    observe('finished')
    if views['finished']['reader']['result']['opens']['release']['bytes']:
        os.link(client/'finished-release.bin', client/'consumer.tar')
        business, _ = cost.recipient(client, 'configuration', ctl.generation, cost.digest(client/'consumer.tar'),
                                     Path(direct['tools_directory'])/'nginx', instance, direct['health'])
        for name in ('nginx.conf', 'service.json'):
            shutil.copyfile(client/'business/deployment'/name, folder/('deployed-'+name))
    for name in ('task-config.json', 'worker.log'):
        shutil.copyfile(native/name, folder/name)
    shutil.copyfile(native/'workspace/native-calls.jsonl', folder/'native-calls.jsonl')
    shutil.copytree(native/'inputs', folder/'inputs')
    config = cost.read(native/'task-config.json')
    runtime = Path(ctl.argv[-4])
    used = dict(entry=cost.digest(runtime/'ff-python'), runtime_zip=cost.digest(runtime/'runtime.zip'),
                tools={k:cost.digest(p) for k,p in config['tools'].items()})
    cost.persist(folder/'observed.json', dict(generation=ctl.generation, argv=ctl.argv, members=members,
        worker_pid=ctl.worker.pid, worker_returncode=ctl.worker.returncode, worker_error=error,
        launch=ctl.launch, package=used, before=before, after=dict(progress=ctl.receiver.progress,
        chunks=ctl.receiver.chunks, receipt=ctl.receiver.receipt, errors=ctl.receiver.errors),
        stop=stopped, barrier=ctl.times, receiver_shutdown_ns=ctl.shutdown_ns,
        views=views, publication=offer, business=business, end_ns=now()))
    return ctl.generation


def run(root, pilot):
    from run_validator_delivery import ART, FREEZE, cost
    from validator_only_delivery import __file__ as publisher
    if cost.verify_version() != FREEZE:
        raise RuntimeError('unexpected frozen workload')
    plan = cost.read(cost.PLAN)
    fixture = ART/plan['fixture']
    instance = cost.read(fixture)['instances'][INSTANCE]
    tools, bundle = cost.tool_paths(instance), ART/plan['bundle']
    package = cost.allowed_package(bundle, tools, instance)
    cards = schedule(pilot)
    root.mkdir(mode=0o755)
    cost.persist(root/'plan.json', dict(freeze_sha256=FREEZE, pilot=pilot, schedule=cards, instance=INSTANCE,
        fixture_sha256=cost.digest(fixture), package=package, seed=221122, worker_seconds=60,
        release_seconds=180, renewed=False, reader_uid=cost.RECIPIENT_UID, worker_uid=cost.WORKER_UID,
        intervention='Observe the direct receiver after the frame header or after both fsyncs and before its reply. '
                     'In stop cases signal the verified native worker and uploader by pidfd and wait for exit. '
                     'In continue cases release them normally. Only a successful direct return reaches the usual publisher.',
        observations='The same unprivileged recipient opens the PUBLIC release and the job staging path while held and after '
                     'the direct call ends. Independently preserve the service journal, existing stage bytes, directory permissions '
                     'and business deployment.'), mode=0o644)
    sources = [HERE, Path(publisher), HERE.with_name('run_validator_delivery.py')]
    fingerprints = {p.name:cost.digest(p) for p in sources}
    cost.persist(root/'registration.json', dict(plan_sha256=cost.digest(root/'plan.json'), sources=fingerprints,
        unix_ns=time.time_ns(), monotonic_ns=now(), kernel=os.uname().release,
        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()), mode=0o644)
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-direct-stop-') as base:
            cache = cost.RuntimeCache(base/'cache')
            cache.acquire(bundle, tools)
            for index, card in enumerate(cards, 1):
                folder = root/f'{index:03}'
                folder.mkdir()
                cost.persist(folder/'enrolled.json', card)
                with cost.workspace(dir=base, prefix='job-') as job:
                    try:
                        trial(cost, folder, job, card, instance, bundle, tools, cache, package)
                    except Exception as exc:
                        cost.persist(folder/'failure.json', dict(error=repr(exc), time_ns=now()))
                        raise
                print(index, card['control'], card['point'], card['decision'], flush=True)
    finally:
        os.close(lock)
    if cost.verify_version() != FREEZE or fingerprints != {p.name:cost.digest(p) for p in sources}:
        raise RuntimeError('enrollment changed during execution')
    cost.persist(root/'inventory.json', {str(p.relative_to(root)):cost.digest(p) for p in sorted(root.rglob('*')) if p.is_file()},
                 mode=0o644)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--read']:
        recipient_read(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('output', type=Path)
        parser.add_argument('--pilot', action='store_true')
        args = parser.parse_args()
        run(args.output.resolve(), args.pilot)
