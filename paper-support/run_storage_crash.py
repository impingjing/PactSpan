"""Place a store process exit on either side of the frozen backend's SQLite commit."""
import argparse
from contextlib import ExitStack
from functools import partial
import io
import itertools
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time

import run_remote_store as remote
from services.architectures import StaticBrokerService

ROOT = remote.SUPPORT
PEER = ROOT/'storage_crash_peer.py'
FIXTURE = 'records/r6-heldout-instances-20261111.json'
MEMBERS = ('transaction.json', 'processes.json', 'requests.jsonl', 'reply.json', 'store.sqlite')


def save(path, value):
    remote.experiment.persist(path, value, mode=0o644)


def measure_task(service, entry, fixture, actor, uid, raw, target):
    exp = remote.experiment
    inputs = {name:data.encode() for name, data in fixture['inputs'].items()}
    task = service.run('reconciliation', inputs, fixture['policy'], lambda feedback, *_:exp.fixed_choice(feedback),
                       approved=True, engine=entry, uid=uid, execution_timeout_ms=60000, grant_lifetime_seconds=180)
    taskdir = Path(task['folder'])
    recipient = raw/target.name
    recipient.mkdir(mode=0o700)
    os.chown(recipient, actor, actor)
    candidate = recipient/'artifact.tar'
    with exp.ConsumerEndpoint(service.catalog) as endpoint:
        read = exp.client_read(endpoint, service.catalog, task['binding'], task.get('object_sha256'), candidate, actor)
    save(target/'consumer.json', {k:read[k] for k in ('returncode', 'receipt', 'argv')})
    shutil.copyfile(candidate, target/'consumer.tar')
    if task['task_complete']:
        posting = exp.application_read(service, fixture, task, candidate, recipient/'application', taskdir, actor)
        save(target/'posting.json', posting)
        shutil.copyfile(recipient/'application/business.sqlite', target/'business.sqlite')
    remote.await_retirement(taskdir/'public')
    save(target/'task.json', task)
    paths = [taskdir/'approval.json', *(taskdir/'public'/name for name in
             ('binding.json', 'execution.json', 'authorization-budget.json', 'lifecycle.jsonl', 'state.json',
              'retirement.jsonl', 'task-contract.json', 'grant.json')), taskdir/'received/object.bin',
             *(taskdir/'received').glob('storage-*.json'), *(taskdir/'public/effects').glob('*.accepted.json'),
             *(taskdir/'public/effects').glob('*.done.json')]
    for path in paths:
        shutil.copyfile(path, target/path.name)
    return task['outcome']


def copy_peer(ssh, host, folder, target, digests):
    if set(digests) != set(MEMBERS):
        raise ValueError('unexpected store snapshot')
    archive = remote.remote(ssh, host, ['tar', '-cf', '-', '-C', folder, *MEMBERS], capture_output=True)
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode='r:') as tar:
        if tar.getnames() != list(MEMBERS):
            raise ValueError('store archive differs from enrollment')
        for member in tar:
            if not member.isfile() or member.size > 1024**2:
                raise ValueError('unexpected store file')
            path = target/member.name
            with path.open('xb') as out:
                shutil.copyfileobj(tar.extractfile(member), out)
            if remote.digest(path) != digests[member.name]:
                raise ValueError('remote store evidence changed during retrieval')


def measure(args):
    actor = int(os.environ.get('SUDO_UID', '0'))
    if not actor or os.geteuid() != 0:
        raise PermissionError('run via sudo from the independent recipient account')
    if remote.experiment.verify(remote.FREEZE) != remote.IDENTITY:
        raise ValueError('unexpected production freeze')
    out = args.output.resolve()
    out.mkdir()
    schedule = ['-'.join(row) for row in itertools.product(('full', 'compact'), ('native', 'mcp'), ('before', 'after'))]
    files = (Path(__file__), PEER, ROOT/'run_remote_store.py', ROOT/'remote_storage_peer.py')
    save(out/'plan.json', dict(freeze=remote.IDENTITY, execution_ms=60000, authorization_s=180,
         fixture=FIXTURE, instance='reconciliation-h00', reader_uid=actor, schedule=schedule,
         source_sha256={p.name:remote.digest(p) for p in files}, registered_unix_ns=time.time_ns(),
         condition='The remote POST handler exits after both inserts immediately before or after SQLite commit. A newly executed interpreter serves the keyed GET only after the writer has been reaped.',
         outcome='Enrol one ledger per boundary, entry and policy. Compare both remote database tables, the local effect disposition, actual downloaded bytes and recipient database. Retain unsuccessful cases.'))
    raw = Path(tempfile.mkdtemp(prefix='pactspan-store-crash-', dir='/var/tmp'))
    raw.chmod(0o711)
    save(out/'local.json', dict(boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(), kernel=os.uname().release,
         work=str(raw), plan_sha256=remote.digest(out/'plan.json'), start_unix_ns=time.time_ns()))
    fixture = json.loads((remote.ART/FIXTURE).read_bytes())['instances']['reconciliation-h00']
    ssh = remote.peer_command(args, actor)
    host = args.host
    with ExitStack() as stack:
        stack.callback(os.close, remote.acquire())
        folder = remote.remote(ssh, host, ['mktemp', '-d', '/tmp/pactspan-store-crash.XXXXXXXXXX'],
                               capture_output=True, text=True).stdout.strip()
        if not re.fullmatch(r'/tmp/pactspan-store-crash\.[A-Za-z0-9]{10}', folder):
            raise ValueError('unexpected remote working directory')
        identity = subprocess.run([*ssh, '-v', host, 'uname -r && cat /proc/sys/kernel/random/boot_id'],
                                  capture_output=True, text=True, timeout=20, check=True)
        kernel, boot = identity.stdout.splitlines()
        fingerprint = re.search(r'Server host key: ([\w@.-]+ SHA256:[\w+/]+)', identity.stderr)
        if not fingerprint:
            raise ValueError('missing authenticated peer identity')
        save(out/'ssh.json', dict(host=host, host_key=fingerprint[1], kernel=kernel, boot=boot, directory=folder))
        remote.deploy(ssh, host, folder)
        remote.remote(ssh, host, ['tee', folder+'/'+PEER.name], input=PEER.read_bytes(), stdout=subprocess.DEVNULL)
        cmd = ['python3', '-B', '-u', folder+'/'+PEER.name, '--source', folder, '--directory', folder]
        peer = subprocess.Popen([*ssh, host, shlex.join(cmd)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        stack.callback(peer.wait, 100)
        stack.callback(peer.stdin.close)
        config = dict(identity=secrets.token_hex(16), account='ledger-stage',
                      **{k:secrets.token_hex(32) for k in ('write_token', 'read_token', 'receipt_key')})
        ready = remote.exchange(peer, {'config':config}, 'ready')
        save(out/'peer.json', ready)
        if (ready['boot'], ready['kernel']) != (boot, kernel) or boot == json.loads((out/'local.json').read_bytes())['boot']:
            raise ValueError('expected two distinct VM boots')
        port = stack.enter_context(remote.forwarding(ssh, host, ready['remote_port']))
        config_path = raw/'store-capabilities.json'
        remote.experiment.persist(config_path, {**config, 'port':port})
        services = {}
        for policy, engine in [('full', remote.experiment.ExecutionService), ('compact', StaticBrokerService)]:
            services[policy] = engine(raw/policy, remote.ART/remote.experiment.BUNDLE, retirement='async')
            services[policy].confirm_artifact_storage = partial(remote.experiment.confirm, service_file=config_path)
        for number, case in enumerate(schedule):
            policy, entry, _ = case.split('-')
            target = out/case
            target.mkdir()
            armed = remote.exchange(peer, {'case':case}, 'armed')
            if armed['case'] != case:
                raise ValueError('different case armed')
            outcome = measure_task(services[policy], entry, fixture, actor, 61111+number, raw, target)
            if not select.select([peer.stdout], [], [], 12)[0]:
                raise TimeoutError('storage successor did not close the case')
            finished = json.loads(peer.stdout.readline())
            if finished['event'] != 'finished' or finished['case'] != case:
                raise ValueError('storage successor closed a different case')
            snapshot = target/'peer'
            snapshot.mkdir()
            copy_peer(ssh, host, folder+'/'+case, snapshot, finished['files'])
            save(target/'peer-snapshot.json', finished)
            print(case, outcome, flush=True)
        remote.exchange(peer, {'stop':True}, 'stopped')
        if peer.wait(timeout=10):
            raise RuntimeError('remote supervisor failed')
    if remote.experiment.verify(remote.FREEZE) != remote.IDENTITY:
        raise ValueError('production freeze changed during run')
    paths = sorted(p for p in out.rglob('*') if p.is_file())
    save(out/'inventory.json', {str(p.relative_to(out)):remote.digest(p) for p in paths})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--host', default='liuwj-kernel')
    parser.add_argument('--ssh-config', type=Path, default=remote.SUPPORT.parent/'vm-keys/ssh_config')
    measure(parser.parse_args())
