"""Place the frozen read-observation workload on the second Linux kernel."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time

from release_peer import ART, CACHE, FROZEN, HERE, VERSION, digest, environment, save


SCRIPTS = ('run_label_binding.py','label_reads.bt','run_retirement_callbacks.py','release_peer.py','label_binding_peer.py')


def inside(base, original):
    if os.geteuid() or os.readlink('/proc/self/ns/mnt') == original:
        raise ValueError('expected a private mount namespace')
    if subprocess.check_output(['findmnt','-n','-o','PROPAGATION','-T',str(CACHE)],text=True).strip() != 'private':
        raise RuntimeError('loader-index mount would propagate')
    subprocess.run(['mount','--bind',str(base/'loader.cache'),str(CACHE)],check=True)
    subprocess.run(['mount','-o','remount,bind,ro',str(CACHE)],check=True)
    view = environment()
    view['mount_options'] = subprocess.check_output(['findmnt','-n','-o','OPTIONS','-T',str(CACHE)],text=True).strip().split(',')
    if view['differing_host_reads'] or 'ro' not in view['mount_options']:
        raise ValueError('frozen dependency view differs')
    save(base/'inside.json',view)
    subprocess.run([sys.executable,'-B',str(HERE/'run_label_binding.py'),str(base/'raw')],check=True)


def measure(output, config, host):
    if os.geteuid() == 0 or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]*',host):
        raise ValueError('use the enrolled SSH alias and its login account')
    source = ART/VERSION
    manifest, archive = source/'freeze.json', source/'tree.tar.gz'
    if digest(manifest) != FROZEN or digest(archive) != json.loads(manifest.read_bytes())['archive_sha256']:
        raise ValueError('unexpected frozen subject')
    output.mkdir()
    ssh = ['ssh','-T','-F',str(config.resolve()),'-o','StrictHostKeyChecking=yes','-o','BatchMode=yes',
           '-o','ConnectTimeout=8']

    def remote(argv, **kwargs):
        return subprocess.run([*ssh,host,shlex.join(map(str,argv))],check=True,**kwargs)

    who = subprocess.run([*ssh,'-v',host,'uname -r'],capture_output=True,text=True,check=True)
    authenticated = re.search(r'Server host key: (\S+) (SHA256:[\w/+]+)',who.stderr)
    if authenticated is None:
        raise ValueError('no recorded peer host key')
    base = Path(remote(['sudo','-n','mktemp','-d','/var/tmp/pactspan-label.XXXXXXXXXX'],capture_output=True,text=True).stdout.strip())
    if not re.fullmatch(r'/var/tmp/pactspan-label\.[a-zA-Z0-9]{10}',str(base)):
        raise ValueError('unexpected peer root')
    local = environment()
    if local['differing_host_reads']:
        raise ValueError('local runtime reads differ from the frozen manifest')
    save(output/'placement.json',dict(local=local,freeze_sha256=FROZEN,registered_unix_ns=time.time_ns(),
        peer_directory=str(base),peer_alias=host,host_key_algorithm=authenticated[1],host_key_fingerprint=authenticated[2],
        scripts={n:digest(HERE/n) for n in SCRIPTS}))
    with tempfile.TemporaryFile() as packet:
        with tarfile.open(fileobj=packet,mode='w') as tar:
            for name in SCRIPTS:
                tar.add(HERE/name,'subject/paper-support/'+name,recursive=False)
            for p in (manifest,archive):
                tar.add(p,'subject/artifacts/'+str(VERSION/p.name),recursive=False)
            tar.add(CACHE,'loader.cache',recursive=False)
        packet.seek(0)
        remote(['sudo','-n','tar','--no-same-owner','-xf','-','-C',base],stdin=packet)
    remote(['sudo','-n','chmod','0711',base])
    art = base/'subject/artifacts'
    remote(['sudo','-n','tar','--no-same-owner','-xzf',art/VERSION/'tree.tar.gz','-C',art])
    scripts = base/'subject/paper-support'
    env_cmd = ['/usr/bin/python3','-B',scripts/'release_peer.py','environment']
    before = json.loads(remote(env_cmd,capture_output=True).stdout)
    save(output/'before.json',before)
    if (before['differing_host_reads'] not in ([],[str(CACHE)]) or before['boot'] == local['boot']
            or before['kernel'] == local['kernel'] or before['kernel'] != who.stdout.strip()):
        raise ValueError('peer identity or host libraries differ from enrollment')
    try:
        with (output/'run.log').open('xb') as stream:
            remote(['sudo','-n','unshare','--mount','--propagation','private','--','/usr/bin/python3','-B',
                    scripts/'label_binding_peer.py','inside',base,before['mount_namespace']],stdout=stream,stderr=subprocess.STDOUT)
    finally:
        after = json.loads(remote(env_cmd,capture_output=True).stdout)
        save(output/'after.json',after)
        if after != before:
            raise RuntimeError('peer host dependency view changed')
        with tempfile.TemporaryFile() as packet:
            remote(['sudo','-n','tar','-czf','-','-C',base,'inside.json','raw'],stdout=packet)
            packet.seek(0)
            with tarfile.open(fileobj=packet,mode='r:gz') as tar:
                for member in tar:
                    if not (member.isfile() or member.isdir()) or Path(member.name).parts[0] not in ('raw','inside.json'):
                        raise ValueError('unexpected observation member')
                    tar.extract(member,output,filter='data')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action',required=True)
    run = commands.add_parser('run')
    run.add_argument('output',type=Path)
    run.add_argument('--config',type=Path,default=HERE.parent/'vm-keys/ssh_config')
    run.add_argument('--host',default='liuwj-kernel')
    mounted = commands.add_parser('inside')
    mounted.add_argument('base',type=Path)
    mounted.add_argument('original')
    args = parser.parse_args()
    if args.action == 'run':
        measure(args.output,args.config,args.host)
    else:
        inside(args.base,args.original)
