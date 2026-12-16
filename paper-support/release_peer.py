"""Run the enrolled format-release workload with its frozen loader cache on a second Linux kernel."""
import argparse
import hashlib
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

HERE = Path(__file__).resolve().parent
ART = HERE.parent / 'artifacts'
FROZEN = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
VERSION = Path('records/final-custody-20261122')
CACHE = Path('/etc/ld.so.cache')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def environment():
    freeze = json.loads((ART / VERSION / 'freeze.json').read_bytes())
    manifest = json.loads((ART / freeze['bundle'] / 'manifest.json').read_bytes())
    return {'kernel': os.uname().release, 'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'mount_namespace': os.readlink('/proc/self/ns/mnt'),
            'host_reads': {n: digest(Path(n)) for n in manifest['host_reads']},
            'differing_host_reads': [n for n, v in manifest['host_reads'].items() if digest(Path(n)) != v]}


def inside(base, original_ns):
    if os.geteuid() or os.readlink('/proc/self/ns/mnt') == original_ns:
        raise RuntimeError('the experiment requires its own privileged mount namespace')
    if subprocess.check_output(['findmnt', '-n', '-o', 'PROPAGATION', '-T', str(CACHE)], text=True).strip() != 'private':
        raise RuntimeError('loader cache mount would propagate')
    subprocess.run(['mount', '--bind', str(base / 'loader.cache'), str(CACHE)], check=True)
    subprocess.run(['mount', '-o', 'remount,bind,ro', str(CACHE)], check=True)
    view = environment()
    view['cache_mount_options'] = subprocess.check_output(['findmnt', '-n', '-o', 'OPTIONS', '-T', str(CACHE)], text=True).strip().split(',')
    save(base / 'inside.json', view)
    if view['differing_host_reads'] or 'ro' not in view['cache_mount_options']:
        raise RuntimeError('frozen runtime dependency view differs')
    subprocess.run([sys.executable, '-B', str(HERE / 'run_fixed_release.py'), '--output', str(base / 'raw')],
                   check=True, cwd=ART)


def run(output, config, host):
    freeze = ART / VERSION / 'freeze.json'
    archive = ART / VERSION / 'tree.tar.gz'
    if digest(freeze) != FROZEN or digest(archive) != json.loads(freeze.read_bytes())['archive_sha256']:
        raise ValueError('source archive does not match the registered freeze')
    if os.geteuid() == 0 or not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]*', host):
        raise ValueError('use the authorized login account and SSH host alias')
    output.mkdir()
    ssh = ['ssh', '-T', '-F', str(config.resolve()), '-o', 'StrictHostKeyChecking=yes', '-o', 'BatchMode=yes',
           '-o', 'ConnectTimeout=8']
    def remote(argv, **kwargs):
        return subprocess.run([*ssh, host, shlex.join(map(str, argv))], check=True, **kwargs)

    local = environment()
    if local['differing_host_reads']:
        raise ValueError('source dependencies changed')
    save(output / 'registration.json', {'freeze_sha256': FROZEN, 'host_alias': host,
         'registered_unix_ns': time.time_ns(), 'workload_driver_sha256': digest(HERE / 'run_fixed_release.py'),
         'peer_driver_sha256': digest(Path(__file__)), 'local': local,
         'scope': 'Identical workload, source archive, programs, public ledger and diagnostic samples. '
                  'Run with all signed host dependency hashes in a private mount namespace. Compare artifact bytes across kernels.'})
    peer = subprocess.run([*ssh, '-v', host, 'uname -r'], capture_output=True, text=True, check=True)
    match = re.search(r'Server host key: ([\w@.-]+) (SHA256:[\w/+]+)', peer.stderr)
    if not match:
        raise RuntimeError('authenticated SSH peer identity missing')
    base = Path(remote(['sudo', '-n', 'mktemp', '-d', '/var/tmp/pactspan-release.XXXXXXXXXX'],
                       capture_output=True, text=True).stdout.strip())
    if not re.fullmatch(r'/var/tmp/pactspan-release\.[A-Za-z0-9]{10}', str(base)):
        raise ValueError('unexpected remote workspace')
    save(output / 'peer.json', {'host_key': match.group(2), 'algorithm': match.group(1),
                                'kernel': peer.stdout.strip(), 'workspace': str(base)})
    root = base / 'subject'
    peer_art = root / 'artifacts'
    peer_script = root / 'paper-support/release_peer.py'
    # Only the sealed public subject, study code and verified loader index travel to the peer.
    files = {f'subject/artifacts/{VERSION}/freeze.json': freeze, f'subject/artifacts/{VERSION}/tree.tar.gz': archive,
             'subject/paper-support/release_peer.py': HERE / 'release_peer.py',
             'subject/paper-support/run_fixed_release.py': HERE / 'run_fixed_release.py', 'loader.cache': CACHE}
    with tempfile.TemporaryFile() as packet:
        with tarfile.open(fileobj=packet, mode='w') as tar:
            for name, path in files.items():
                tar.add(path, arcname=name, recursive=False)
        packet.seek(0)
        remote(['sudo', '-n', 'tar', '--no-same-owner', '-xf', '-', '-C', base], stdin=packet)
    remote(['sudo', '-n', 'chmod', '0711', base])
    remote(['sudo', '-n', 'tar', '--no-same-owner', '-xzf', peer_art / VERSION / 'tree.tar.gz', '-C', peer_art])
    observer = ['python3', '-B', peer_script, 'environment']
    before = json.loads(remote(observer, capture_output=True).stdout)
    save(output / 'host-before.json', before)
    if before['differing_host_reads'] not in ([], [str(CACHE)]) or before['boot'] == local['boot'] or before['kernel'] == local['kernel']:
        raise ValueError('expected an independent kernel with compatible frozen libraries')
    try:
        with (output / 'run.log').open('xb') as log:
            remote(['sudo', '-n', 'unshare', '--mount', '--propagation', 'private', '--', '/usr/bin/python3',
                    '-B', peer_script, 'inside', base, before['mount_namespace']], stdout=log, stderr=subprocess.STDOUT)
    finally:
        after = json.loads(remote(observer, capture_output=True).stdout)
        save(output / 'host-after.json', after)
        if after != before:
            raise ValueError('peer dependency view changed outside the experiment namespace')
    with tempfile.TemporaryFile() as packet:
        remote(['sudo', '-n', 'tar', '-czf', '-', '-C', base, 'inside.json', 'raw'], stdout=packet)
        packet.seek(0)
        with tarfile.open(fileobj=packet, mode='r:gz') as tar:
            for m in tar:
                if not (m.isfile() or m.isdir()) or (m.name != 'inside.json' and Path(m.name).parts[:1] != ('raw',)):
                    raise ValueError('unexpected remote result member')
                tar.extract(m, output, filter='data')
    inside_view = json.loads((output / 'inside.json').read_bytes())
    if (inside_view['host_reads'] != local['host_reads'] or inside_view['mount_namespace'] == before['mount_namespace']
            or inside_view['boot'] != before['boot'] or inside_view['kernel'] != before['kernel']):
        raise ValueError('peer execution environment differs from the registered comparison')
    subprocess.run([sys.executable, '-B', str(HERE / 'check_fixed_release.py'), str(output / 'raw'),
                    '--output', str(output / 'oracle.json')], check=True)
    print(before['kernel'], 'verified', output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('environment')
    child = sub.add_parser('inside')
    child.add_argument('base', type=Path)
    child.add_argument('original_ns')
    entry = sub.add_parser('run')
    entry.add_argument('--output', type=Path, required=True)
    entry.add_argument('--ssh-config', type=Path, default=HERE.parent / 'vm-keys/ssh_config')
    entry.add_argument('--host', default='liuwj-kernel')
    args = parser.parse_args()
    if args.command == 'environment':
        print(json.dumps(environment(), sort_keys=True))
    elif args.command == 'inside':
        inside(args.base, args.original_ns)
    else:
        run(args.output.resolve(), args.ssh_config, args.host)
