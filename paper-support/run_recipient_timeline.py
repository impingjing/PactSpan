"""Observe an approved recipient throughout the frozen Nginx completion and ordinary cancellation workloads."""
import argparse
import hashlib
from itertools import product
import json
import multiprocessing
import os
from pathlib import Path
import random
import select
import shutil
import subprocess
import sys
import time

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent / 'artifacts'
sys.path.insert(0, str(ART))
from services.consumer import ConsumerEndpoint, consume

VERSION = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
BUNDLE = 'build/r8-pactspan-runtime-20261114'
INTERVAL_NS = 25_000_000
RECIPIENT_UID = 1001


def write(path, value):
    with path.open('x') as out:
        json.dump(value, out, sort_keys=True, indent=2)
        out.write('\n')


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def subscribe(output):
    request = json.loads(sys.stdin.buffer.readline())
    endpoint = tuple(request['endpoint'])
    if endpoint[0] != '127.0.0.1' or os.getuid() != RECIPIENT_UID:
        raise ValueError('study recipient or endpoint differs')
    write(output/'identity.json', dict(pid=os.getpid(), uid=os.getuid(), euid=os.geteuid(),
                                      gid=os.getgid(), groups=os.getgroups()))
    objects = output/'objects'
    objects.mkdir()
    destination = output/'latest.tar'
    clock = time.monotonic_ns()
    final = False
    with (output/'reads.jsonl').open('x', buffering=1) as log:
        while True:
            start = time.monotonic_ns()
            attempt = dict(scheduled_ns=clock, final=final)
            try:
                reply = consume(endpoint, request['capability'], destination)
                fingerprint = sha(destination)
                actual = destination.stat().st_size
                if fingerprint != reply['download_sha256'] or actual != reply['download_bytes']:
                    raise ValueError('saved client bytes differ from receipt')
                copy = objects/fingerprint
                if not copy.exists():
                    shutil.copyfile(destination, copy)
                attempt.update(receipt=reply, object_sha256=fingerprint, bytes=actual)
            except Exception as error:
                attempt.update(error=repr(error), begin_ns=start, end_ns=time.monotonic_ns())
            print(json.dumps(attempt, sort_keys=True), file=log)
            if final:
                return
            clock += INTERVAL_NS
            now = time.monotonic_ns()
            if clock <= now:
                clock += ((now-clock)//INTERVAL_NS+1)*INTERVAL_NS
            if select.select([sys.stdin.buffer], [], [], max(0, (clock-time.monotonic_ns())/1e9))[0]:
                if sys.stdin.buffer.readline() != b'collected\n':
                    raise RuntimeError('observer supervisor stopped before collection')
                final = True
                clock = time.monotonic_ns()


def workload(card, location, folder):
    sys.path.insert(0,str(ART/'experiments'))
    from effect_round import child
    choice = {'complete':'ordinary', 'cancel':'cancel_after_accept'}[card['decision']]
    child(dict(scenario=choice, protection=card['protection'], entry=card['entry']), location, folder, BUNDLE)


def registered_binding(folder, service, subject):
    generation = None
    deadline = time.monotonic()+60
    while time.monotonic() < deadline:
        if generation is None and (folder/'prepared.json').is_file():
            generation = json.loads((folder/'prepared.json').read_bytes())['generation']
        if generation is not None:
            with service.catalog.connect() as db:
                row = db.execute('SELECT binding FROM tasks WHERE generation=?', (generation,)).fetchone()
            if row:
                return json.loads(row[0])
        if not subject.is_alive():
            raise RuntimeError('workload exited before observation could start')
        time.sleep(.01)
    raise TimeoutError('no registered result within the enrolled startup interval')


def enroll_observer(service, endpoint, binding, evidence, client):
    approved = json.loads((evidence/'prepared.json').read_bytes())['contract']['contract']
    lifetime = approved['expires_unix'] - int(time.time()) - 1
    if lifetime <= 0:
        raise ValueError('approval expired before subscription')
    capability = service.catalog.capability(binding, lifetime=lifetime)
    if capability['body']['expires_unix'] > approved['expires_unix']:
        raise ValueError('subscription exceeds original deadline')
    request = dict(endpoint=list(endpoint.endpoint), capability=capability)
    write(evidence/'subscription.json', request)
    with (evidence/'subscriber-stderr.txt').open('xb') as err:
        proc = subprocess.Popen([sys.executable,'-B',__file__,'watch',str(client)], stdin=subprocess.PIPE,
                                stdout=subprocess.DEVNULL, stderr=err, user=RECIPIENT_UID, group=RECIPIENT_UID,
                                extra_groups=[])
    try:
        proc.stdin.write(json.dumps(request).encode()+b'\n')
        proc.stdin.flush()
    except BaseException:
        proc.stdin.close()
        proc.wait(timeout=10)
        raise
    return proc


def finish_observer(proc):
    try:
        proc.stdin.write(b'collected\n')
        proc.stdin.flush()
    finally:
        proc.stdin.close()
    if proc.wait(timeout=15) != 0:
        raise RuntimeError('independent recipient failed')


def trial(cost, folder, work, card):
    kind = cost.ExecutionService if card['protection']=='full' else cost.StaticBrokerService
    location = work/'service'
    service = kind(location, ART/BUNDLE)
    client = work/'client'
    client.mkdir(mode=0o700)
    os.chown(client, RECIPIENT_UID, RECIPIENT_UID)
    subject = multiprocessing.get_context('spawn').Process(target=workload, args=(card, location, folder))
    observer = None
    with ConsumerEndpoint(service.catalog) as endpoint:
        subject.start()
        try:
            binding = registered_binding(folder, service, subject)
            generation = binding['generation']
            write(folder/'registered-binding.json', binding)
            observer = enroll_observer(service, endpoint, binding, folder, client)
            subject.join(90)
            if subject.exitcode != 0:
                raise RuntimeError(f'workload did not finish normally: {subject.exitcode}')
            recovery_begin = time.monotonic_ns()
            recovery = service.recover(generation)
            recovery_end = time.monotonic_ns()
            write(folder/'recovery.json', dict(begin_ns=recovery_begin, end_ns=recovery_end, result=recovery))
            collect_begin = time.monotonic_ns()
            collection = service.collect(generation, retention_seconds=0)
            collect_end = time.monotonic_ns()
            write(folder/'collection.json', dict(begin_ns=collect_begin, end_ns=collect_end, result=collection))
            finish_observer(observer)
            summary = Path(collection['summary_retained'])
            shutil.copyfile(summary, folder/'terminal-summary.json')
            shutil.copyfile(summary.with_suffix('.tar.gz'), folder/'audit.tar.gz')
            shutil.copytree(client, folder/'customer')
            if card['decision'] == 'complete':
                tools = cost.tool_paths({'application':'configuration'})
                deployed = cost.client([ART/'services/application_consumer.py','--application','configuration',
                    '--artifact',client/'latest.tar','--generation',generation,'--output',client/'deployment',
                    '--nginx',tools['nginx']])
                write(folder/'deployment.json', deployed)
            write(folder/'processes.json', dict(producer=subject.pid, subscriber=observer.pid,
                                               producer_exit=subject.exitcode, subscriber_exit=observer.returncode))
        finally:
            if subject.is_alive():
                subject.terminate()
                subject.join(10)
            if observer is not None and observer.poll() is None:
                observer.terminate()
                observer.wait(timeout=10)
    write(folder/'endpoint-events.json', endpoint.events)


def schedule(pilot):
    rng = random.Random(20261122)
    if pilot:
        return [dict(block=0,protection='full',entry='native',decision='complete'),
                dict(block=0,protection='static',entry='mcp',decision='cancel')]
    deck = []
    for block in (1,2):
        cards = list(product(('full','static'), ('native','mcp'), ('complete','cancel')))
        rng.shuffle(cards)
        deck.extend(dict(block=block,protection=p,entry=e,decision=d) for p,e,d in cards)
    return deck


def run(root, pilot):
    sys.path.insert(0,str(ART/'experiments'))
    import final_service_cost as cost
    if cost.verify_version()!=VERSION:
        raise ValueError('frozen subject changed')
    root.mkdir(mode=0o700)
    deck = schedule(pilot)
    write(root/'plan.json', dict(pilot=pilot,freeze_sha256=VERSION,cards=deck,period_ns=INTERVAL_NS,
        recipient_uid=RECIPIENT_UID, workload='existing ordinary Nginx and operator cancellation at accepted public staging',
        workload_source_sha256=sha(ART/'experiments/effect_round.py'), budget_ms=60000, grant_seconds=180,
        rule='One read capability per registered result, valid no longer than its original approval. An independent '
             'recipient polls on a fixed clock and makes one final read following collection. No release, delay or '
             'retry is triggered by the observer. Count in-window reads only when the entire client and endpoint '
             'intervals fit strictly between the recorded boundaries. Retain missed windows and every enrollment.'))
    shutil.copyfile(__file__,root/'driver.py')
    write(root/'registration.json', dict(freeze_sha256=VERSION, driver_sha256=sha(root/'driver.py'),
        plan_sha256=sha(root/'plan.json'), utc_ns=time.time_ns(), monotonic_ns=time.monotonic_ns(),
        kernel=os.uname().release, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    lock = cost.acquire()
    try:
        with cost.workspace(prefix='pactspan-recipient-timeline-', dir='/var/tmp') as base:
            for index, card in enumerate(deck,1):
                work, folder = base/f'{index:04}',root/f'{index:04}'
                work.mkdir(mode=0o711)
                folder.mkdir(mode=0o700)
                write(folder/'enrolled.json', card)
                try:
                    trial(cost, folder, work, card)
                except Exception as e:
                    write(folder/'incomplete.json', dict(error=repr(e), workspace=str(work)))
                    raise
                print(index,len(deck),card['protection'],card['entry'],card['decision'],flush=True)
    finally:
        os.close(lock)
    if cost.verify_version()!=VERSION or sha(Path(__file__))!=sha(root/'driver.py'):
        raise ValueError('workload or observer changed during the registered run')
    write(root/'evidence-hashes.json',{str(p.relative_to(root)):sha(p) for p in sorted(root.rglob('*')) if p.is_file()})


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command',required=True)
    job = sub.add_parser('run')
    job.add_argument('--output',type=Path,required=True)
    job.add_argument('--pilot',action='store_true')
    watch = sub.add_parser('watch')
    watch.add_argument('folder',type=Path)
    args = parser.parse_args()
    if args.command == 'run':
        run(args.output.resolve(), args.pilot)
    else:
        subscribe(args.folder)
