"""Measure an approved ledger with the frozen cooperating HTTP store on a second VM."""
import argparse
from contextlib import ExitStack, contextmanager
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

SUPPORT = Path(__file__).resolve().parent
ART = SUPPORT.parent/'artifacts'
sys.path.insert(0, str(ART/'experiments'))
import idempotent_store_round as experiment
from check_storage_receipts import archive
from runtime_lock import acquire
from services.execution import await_retirement

FREEZE = ART/'records/final-custody-20261122'
IDENTITY = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
SOURCES = ('experiments/idempotent_store_round.py', 'services/idempotent_storage.py', 'flowfence/policy.py')
PEER = SUPPORT/'remote_storage_peer.py'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def exchange(peer, request, expected):
    peer.stdin.write(json.dumps(request)+'\n')
    peer.stdin.flush()
    if not select.select([peer.stdout], [], [], 20)[0]:
        raise TimeoutError('remote store did not acknowledge '+expected)
    line = peer.stdout.readline()
    if not line:
        raise RuntimeError('remote store closed the control channel before '+expected)
    reply = json.loads(line)
    if reply['event'] != expected:
        raise ValueError('unexpected response from the enrolled peer')
    return reply


@contextmanager
def forwarding(ssh, host, port):
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        local_port = s.getsockname()[1]
    process = subprocess.Popen([*ssh, '-N', '-L', f'127.0.0.1:{local_port}:127.0.0.1:{port}', host])
    try:
        until = time.monotonic()+12
        while time.monotonic()<until and process.poll() is None:
            try:
                with socket.create_connection(('127.0.0.1',local_port), timeout=.2):
                    break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError('SSH loopback forwarding did not start')
        yield local_port
    finally:
        process.terminate()
        process.wait(timeout=10)


def peer_command(args, actor):
    # SSH runs as the invoking user. Privilege is confined to the local experiment.
    return ['sudo','-n','-u','#'+str(actor),'--','ssh','-T','-F',str(args.ssh_config.resolve()),
            '-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ExitOnForwardFailure=yes',
            '-o','ControlMaster=no','-o','ControlPath=none']


def remote(ssh, host, argv, **kwargs):
    return subprocess.run([*ssh,host,shlex.join(map(str,argv))],check=True,timeout=30,**kwargs)


def deploy(ssh, host, folder):
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w') as tar:
        tar.add(PEER, 'remote_storage_peer.py')
        for name in SOURCES:
            tar.add(ART/name, name)
    remote(ssh,host,['tar','-xf','-','-C',folder],input=payload.getvalue())


def ordinary_task(service, fixture, mode, uid, raw, actor):
    target = raw/mode
    target.mkdir()
    inputs = {k:v.encode() for k,v in fixture['inputs'].items()}
    out = service.run('reconciliation',inputs,fixture['policy'],lambda r,*_:experiment.fixed_choice(r),
                      approved=True,uid=uid)
    case = Path(out['folder'])
    clients = target/'recipient'
    clients.mkdir(mode=0o700)
    os.chown(clients,actor,actor)
    artifact = clients/'artifact.tar'
    with experiment.ConsumerEndpoint(service.catalog) as endpoint:
        read = experiment.client_read(endpoint,service.catalog,out['binding'],out.get('object_sha256'),artifact,actor)
    if read['returncode']:
        raise RuntimeError('independent recipient could not read the decision')
    business = None
    if out['task_complete']:
        business = experiment.application_read(service,fixture,out,artifact,clients/'application',case,actor)
    experiment.persist(target/'observations.json',{'freeze_sha256':IDENTITY,'mode':mode,'task':out,
                                                'consumer':read,'application':business})
    await_retirement(case/'public')
    return out['outcome']


def measure(args):
    actor = int(os.environ.get('SUDO_UID','0'))
    if not actor or os.geteuid():
        raise PermissionError('launch via sudo from the recipient account')
    if experiment.verify(FREEZE)!=IDENTITY:
        raise ValueError('unexpected frozen implementation')
    output = args.output.resolve()
    output.mkdir()
    save = partial(experiment.persist, mode=0o644)
    plan = {'modes':list(experiment.MODES),'freeze_sha256':IDENTITY,'execution_ms':60000,'authorization_seconds':180,
            'network':'SSH local forwarding over the enrolled second VM','entry':'native','protection':'full',
            'fixture':'reconciliation-h00','outcome':'remote durable database, actual consumer bytes and posted ledger',
            'count':'one observation per mode, fixed order, no replacement'}
    save(output/'plan.json',plan)
    save(output/'registration.json',{'freeze_sha256':IDENTITY,'driver_sha256':digest(Path(__file__)),
         'peer_sha256':digest(PEER),'plan_sha256':digest(output/'plan.json'),'registered_unix_ns':time.time_ns()})
    raw = Path(tempfile.mkdtemp(prefix='pactspan-remote-store-',dir='/var/tmp'))
    raw.chmod(0o711)
    save(output/'raw-location.json',{'local_directory':str(raw)})
    ssh = peer_command(args,actor)
    host = args.host
    with ExitStack() as stack:
        lock = acquire()
        stack.callback(os.close,lock)
        location = remote(ssh,host,['mktemp','-d','/tmp/pactspan-store.XXXXXXXXXX'],capture_output=True,text=True).stdout.strip()
        if not re.fullmatch(r'/tmp/pactspan-store\.[A-Za-z0-9]{10}',location):
            raise ValueError('unexpected peer working directory')
        # Inspect the authenticated OS boot separately from the storage process.
        info = subprocess.run([*ssh,'-v',host,'uname -r && cat /proc/sys/kernel/random/boot_id'],
                              check=True,capture_output=True,text=True,timeout=20)
        kernel,boot = info.stdout.splitlines()
        server_key = re.search(r'Server host key: ([\w@.-]+ SHA256:[\w+/]+)',info.stderr)
        if not server_key:
            raise ValueError('authenticated SSH host-key observation missing')
        algorithm,fingerprint = server_key[1].split()
        save(output/'authenticated-ssh-peer.json',{'boot_id':boot,'kernel':kernel,'host_key_algorithm':algorithm,
             'host_key_fingerprint':fingerprint,
             'database_path':location+'/store.sqlite','remote_login':host})
        deploy(ssh,host,location)
        argv = ['python3','-B','-u',location+'/remote_storage_peer.py','--source',location,'--db',location+'/store.sqlite']
        peer = subprocess.Popen([*ssh,host,shlex.join(argv)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        stack.callback(peer.wait,12)
        stack.callback(peer.stdin.close)
        config = {'identity':secrets.token_hex(16),'account':'ledger-stage',
                  **{k:secrets.token_hex(32) for k in ('write_token','read_token','receipt_key')}}
        ready = exchange(peer,{'config':config},'ready')
        save(output/'peer-ready.json',ready)
        local_boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        if ready['boot_id']!=boot or ready['kernel']!=kernel or boot==local_boot:
            raise RuntimeError('store and caller must occupy the two enrolled VM boots')
        port = stack.enter_context(forwarding(ssh,host,int(ready['remote_port'])))
        config_path = raw/'store-capabilities.json'
        experiment.persist(config_path,{**config,'port':port})
        fixture = json.loads((ART/'records/r6-heldout-instances-20261111.json').read_bytes())['instances'][plan['fixture']]
        service = experiment.ExecutionService(raw/'pactspan',ART/experiment.BUNDLE,retirement='async')
        service.confirm_artifact_storage = partial(experiment.confirm,service_file=config_path)
        for i,mode in enumerate(plan['modes']):
            ack = exchange(peer,{'mode':mode},'serving')
            if ack['mode']!=mode:
                raise RuntimeError('remote service failed to confirm condition')
            outcome = ordinary_task(service,fixture,mode,61111+i,raw,actor)
            print(mode,outcome,flush=True)
        stopped = exchange(peer,{'stop':True},'stopped')
        if peer.wait(timeout=12):
            raise RuntimeError('remote service did not shut down cleanly')
        save(output/'peer-stopped.json',stopped)
        with (raw/'store.sqlite').open('xb') as dest:
            remote(ssh,host,['cat',location+'/store.sqlite'],stdout=dest)
        size = (raw/'store.sqlite').stat().st_size
        checksum = digest(raw/'store.sqlite')
        if checksum!=stopped['database_sha256'] or size!=stopped['database_bytes']:
            raise ValueError('retained remote database differs from retrieved file')
        save(output/'placement.json',{'freeze_sha256':IDENTITY,'local_boot_id':local_boot,'local_kernel':os.uname().release,
             'peer_boot_id':boot,'peer_kernel':kernel,'peer_database_sha256':checksum,'peer_database_bytes':size})
    pack = raw/'evidence'
    archive(raw,pack)
    for file in pack.iterdir():
        shutil.move(file,output/file.name)
    if experiment.verify(FREEZE)!=IDENTITY:
        raise ValueError('frozen code changed during measurement')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--host',default='liuwj-kernel')
    parser.add_argument('--ssh-config',type=Path,default=SUPPORT.parent/'vm-keys/ssh_config')
    measure(parser.parse_args())
