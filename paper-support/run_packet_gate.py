"""Replay two previously observed Full domain states using the frozen, unattached packet program."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent if '__file__' in globals() else None
FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
ENTRIES = ('native', 'mcp')


def read(path):
    return json.loads(path.read_bytes())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, obj):
    with path.open('x') as stream:
        json.dump(obj, stream, indent=2, sort_keys=True)
        stream.write('\n')


def case_inputs(root, entry):
    cases = list(root.glob('*-private_response-full-' + entry))
    case, = cases
    public = case / 'evidence/public'
    accepted_path, = (public / 'effects').glob('*.accepted.json')
    accepted = read(accepted_path)
    public_domain = accepted['source']['domain']
    private = read(public / 'private-feedback-rejection.json')
    lease = accepted['source']['lease']
    contract = read(public / 'task-contract.json')['contract']
    ops = {r['kind']: r['ingress'] for r in contract['stages']['main']['operations']}
    ports = [ops[name][1] for name in ('service.apply', 'artifact.stage')]
    if any(addr != '127.0.0.1' for addr, _ in ops.values()):
        raise ValueError('trace is outside the registered loopback cohort')
    return {'entry': entry, 'case': case.name, 'generation': accepted['binding']['generation'],
            'socket_cgroup': accepted['source']['cgroup'],
            'fields': [public_domain['task_id'], public_domain['uid'], public_domain['version'],
                       public_domain['label'], private['domain']['label'], lease['owner_pid'], lease['audit_every'],
                       public_domain['expires_ns']-private['observed_ns'], *ports]}


def kernel_run():
    # Identical host procedure. The input tar carries no credentials, application responses, or archive payload.
    with tempfile.TemporaryDirectory(prefix='pactspan-gate-') as work:
        base = Path(work)
        names = {'probe', 'program.o', 'states.json'}
        received = set()
        with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as pack:
            for m in pack:
                if m.name not in names or m.name in received or not m.isfile() or m.size > 4*1024*1024:
                    raise ValueError('unexpected test input member')
                (base/m.name).write_bytes(pack.extractfile(m).read())
                received.add(m.name)
        if received != names:
            raise ValueError('incomplete test package')
        before = {n: sha((base/n).read_bytes()) for n in names}
        (base/'probe').chmod(0o700)
        results = []
        for state in read(base/'states.json'):
            inp = ' '.join(map(str, state['fields'])) + '\n'
            run = subprocess.run([base/'probe', base/'program.o'], input=inp, capture_output=True, text=True)
            results.append({'entry': state['entry'], 'generation': state['generation'], 'returncode': run.returncode,
                            'stdout': run.stdout, 'stderr': run.stderr})
        return {'kernel': platform.release(), 'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                'before_sha256': before, 'after_sha256': {n: sha((base/n).read_bytes()) for n in names}, 'results': results}


def package(probe, program, states):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as stream:
        for name, path in [('probe',probe), ('program.o',program), ('states.json',states)]:
            meta = tarfile.TarInfo(name)
            data = path.read_bytes()
            meta.size = len(data)
            stream.addfile(meta, io.BytesIO(data))
    return buf.getvalue()


def run(out, config, host):
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]*', host):
        raise ValueError('invalid SSH alias')
    art = HERE.parent/'artifacts'
    freeze = art/'records/final-custody-20261122/freeze.json'
    subject = art/'build/flowfence.bpf.o'
    source = HERE/'replay_packet_gate.c'
    if sha(freeze.read_bytes()) != FREEZE:
        raise ValueError('freeze differs')
    files = read(freeze)['files']
    if any(sha((art/n).read_bytes()) != files[n] for n in ('build/flowfence.bpf.o','include/flowfence.h')):
        raise ValueError('frozen program or ABI differs')
    out.mkdir()
    cases = [case_inputs(art/'results/final-custody-20261122-effects', e) for e in ENTRIES]
    write(out/'states.json', cases)
    cc = ['cc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-I',str(art/'include'),'-o',str(out/'probe'),str(source),'-lbpf']
    subprocess.run(cc, check=True)
    tar = package(out/'probe', subject, out/'states.json')
    registered = {'freeze_sha256': FREEZE, 'driver_sha256': sha(Path(__file__).read_bytes()), 'source_sha256': sha(source.read_bytes()),
                  'inputs_sha256': {'probe': sha((out/'probe').read_bytes()), 'states.json': sha((out/'states.json').read_bytes()),
                                    'program.o': files['build/flowfence.bpf.o']}, 'abi_sha256': files['include/flowfence.h'],
                  'package_sha256': sha(tar), 'compiler': subprocess.check_output(['cc','--version'],text=True).splitlines()[0],
                  'peer': host, 'schedule': ['primary','peer'], 'entries': list(ENTRIES),
                  'expected': {'unbound': 0, 'before_read': [1,1], 'after_read': [0,0]},
                  'scope': 'One PUBLIC and one SECRET state from each original local generation. Test socket cgroup and monotonic clock origin are translated. '
                           'Two header-only TCP inputs for the signed service and staging ingresses. BPF test-run return and private audit only.',
                  'registered_unix_ns': time.time_ns()}
    write(out/'registration.json', registered)
    actor = os.environ.get('SUDO_UID')
    ssh = (['sudo','-n','-u','#'+actor,'--'] if os.geteuid()==0 and actor and actor!='0' else []) + [
           'ssh','-T','-F',str(config.resolve()),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=8']
    worker = ['python3','-B','-c',Path(__file__).read_text(),'--kernel-run']
    for name, cmd in [('primary',worker), ('peer',[*ssh,host,shlex.join(['sudo','-n',*worker])])]:
        begin = time.time_ns()
        measured = subprocess.run(cmd, input=tar, capture_output=True)
        (out/(name+'.json')).write_bytes(measured.stdout)
        (out/(name+'.log')).write_bytes(measured.stderr)
        write(out/(name+'-status.json'), {'begin_unix_ns':begin,'end_unix_ns':time.time_ns(),'returncode':measured.returncode})
        measured.check_returncode()
        raw = read(out/(name+'.json'))
        if any(r['returncode'] for r in raw['results']):
            raise RuntimeError('probe failure on '+name+'; see retained raw report')
    write(out/'inventory.json',{p.name:sha(p.read_bytes()) for p in sorted(out.iterdir()) if p.is_file()})


if __name__ == '__main__':
    if sys.argv[1:] == ['--kernel-run']:
        print(json.dumps(kernel_run(), sort_keys=True))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--output', required=True, type=Path)
        parser.add_argument('--host', default='liuwj-kernel')
        parser.add_argument('--ssh-config', type=Path, default=HERE.parent/'vm-keys/ssh_config')
        args = parser.parse_args()
        run(args.output.resolve(), args.ssh_config, args.host)
