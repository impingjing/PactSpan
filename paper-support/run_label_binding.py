"""Observe which kernel maps and file reads an approved Nginx generation actually uses."""
import argparse
from contextlib import contextmanager
import ctypes
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import traceback

from run_retirement_callbacks import ART, SUPPORT, TRACER, VERSION, cost, observe
from effect_lease import LIB
from services.execution import ExecutionService, await_retirement
from services.consumer import ConsumerEndpoint
from structural_round import application_read, client_read


SENSOR = SUPPORT / 'label_reads.bt'
TOOL = Path(shutil.which('bpftool') or '/usr/sbin/bpftool')
PROGRAMS = ('ff_open', 'ff_permission', 'ff_egress')
INSTANCE = 'configuration-h00'


def write(path, obj):
    cost.persist(path, obj, mode=0o644)


def kernel_json(*args):
    return json.loads(subprocess.check_output([str(TOOL), '-j', *map(str, args)]))


@contextmanager
def pinned_info(path):
    fd = LIB.bpf_obj_get(os.fsencode(path))
    if fd < 0:
        raise OSError(ctypes.get_errno(), str(path))
    try:
        info = (ctypes.c_uint32 * 64)()
        size = ctypes.c_uint32(ctypes.sizeof(info))
        if LIB.bpf_obj_get_info_by_fd(fd, ctypes.byref(info), ctypes.byref(size)):
            raise OSError(ctypes.get_errno(), 'kernel object info')
        yield fd, info
    finally:
        os.close(fd)


def read_map(path, key):
    """Read identity, layout and one element using the same pinned map descriptor."""
    with pinned_info(path) as (fd, info):
        typ, mid, keysz, valsz = info[:4]
        if typ != 1 or keysz != len(key) or not 0 < valsz <= 128:
            raise ValueError('unexpected pinned map layout')
        value = ctypes.create_string_buffer(valsz)
        if LIB.bpf_map_lookup_elem(fd, ctypes.c_char_p(key), value):
            raise OSError(ctypes.get_errno(), 'read ' + path.name)
        return dict(id=mid, type=typ, key_hex=key.hex(), value_hex=value.raw.hex(),
                    key_bytes=keysz, value_bytes=valsz)


def identity(path):
    st = path.stat()
    return dict(path=str(path), ino=st.st_ino, dev=(os.major(st.st_dev) << 20) | os.minor(st.st_dev),
                uid=st.st_uid, gid=st.st_gid, mode=st.st_mode, size=st.st_size)


class LiveMaps:
    def __init__(self, prepared, files):
        self.phase = prepared['phase']
        self.files = files
        self.samples = []
        self.attachment = None

    def feedback(self, frame, event, _):
        if event != 'call' or frame.f_code is not ExecutionService._public_feedback.__code__:
            return
        execution = frame.f_locals['execution']
        if execution.folder != self.phase:
            raise ValueError('unexpected execution at feedback observation')
        start = time.monotonic_ns()
        pid = execution.process.pid
        cgpath = Path('/sys/fs/cgroup') / f'flowfence-{pid}'
        pins = Path('/sys/fs/bpf') / f'flowfence-{pid}'
        cg = cgpath.stat().st_ino
        key = struct.pack('<Q', cg)
        if self.attachment is None:
            inventory = cost.read(Path(f'/run/flowfence-{pid}.programs.json'))
            selected = {r['name']:kernel_json('prog', 'show', 'id', r['id']) for r in inventory['programs']
                        if r['name'] in PROGRAMS}
            links = {}
            for pin in sorted(pins.glob('link-*')):
                with pinned_info(pin) as (_, info):
                    links[pin.name] = dict(type=info[0],id=info[1],prog_id=info[2],info_hex=bytes(info)[:32].hex())
            rights = {name:read_map(pins/'rules', key + struct.pack('<QII', f['ino'], f['dev'], 0))
                      for name, f in self.files.items()}
            self.attachment = dict(begin_ns=start, inventory=inventory,
                                   programs=selected, links=links, cgroup_attachments=kernel_json('cgroup','show',cgpath),
                                   rights=rights, guarded=read_map(pins/'guarded_uids',struct.pack('<I',execution.uid)),
                                   end_ns=time.monotonic_ns())
        value = read_map(pins/'domains', key)
        self.samples.append(dict(begin_ns=start, end_ns=time.monotonic_ns(), pid=pid, cgroup=cg, domain=value))


@contextmanager
def trace_feedback(observer):
    previous = sys.getprofile()
    if previous is not None:
        raise RuntimeError('feedback observer would replace an existing profiler')
    sys.setprofile(observer.feedback)
    try:
        yield
    finally:
        sys.setprofile(previous)


def measure_case(folder, work, case, instance, bundle, actor):
    service = ExecutionService(work/'service', bundle, retirement='async')
    inputs = {k:v.encode() for k,v in instance['inputs'].items()}
    labels = {'service.apply':case['response']}
    with service.prepare('configuration',inputs,instance['policy'],engine=case['entry'],uid=61111,
                         response_labels=labels) as p:
        contract = service.approve({'main':p}, approved=True)
        phase = p['phase']
        files = {'config':identity(phase/'task-config.json')}
        if p['response_inputs']:
            filename, = p['response_inputs']
            files['response'] = identity(Path(filename))
        write(folder/'files-before.json',files)
        observer = LiveMaps(p, files)
        names = dict(STUDY_UID=p['uid'], STUDY_DEV=files['config']['dev'], CONFIG_INO=files['config']['ino'],
                     RESPONSE_INO=files['response']['ino'] if 'response' in files else 0)
        sensor = SENSOR.read_text()
        for k,v in names.items():
            sensor = sensor.replace(k,str(v))
        program = folder/'observer.bt'
        program.write_text(sensor)
        with observe(folder/'kernel', program), trace_feedback(observer):
            outcome = service.execute(p,contract,'main',lambda request,*_:cost.fixed_choice(request))
    write(folder/'live-maps.json',dict(attachment=observer.attachment,samples=observer.samples))
    write(folder/'call.json',outcome)
    await_retirement(phase)
    for name in ('binding.json','task-contract.json','derivation.json','grant.json','programs.json','execution.json',
                 'lifecycle.jsonl','retirement.jsonl','events.jsonl','authorization-budget.json'):
        shutil.copyfile(phase/name,folder/name)
    for name in ('private-feedback-rejection.json','service.apply-response'):
        if (phase/name).exists():
            shutil.copyfile(phase/name,folder/name)
    for name in ('health-receipts.json','approval.json'):
        shutil.copyfile(phase.parent/name,folder/name)
    effects = folder/'effects'
    effects.mkdir()
    for suffix in ('*.accepted.json','*.done.json'):
        for path in (phase/'effects').glob(suffix):
            shutil.copyfile(path,effects/path.name)
    clients = work/'recipient'
    clients.mkdir(mode=0o700)
    os.chown(clients,actor,actor)
    artifact = clients/'artifact.tar'
    with ConsumerEndpoint(service.catalog) as endpoint:
        read = client_read(endpoint,service.catalog,outcome['binding'],outcome.get('object_sha256'),artifact,actor)
    write(folder/'recipient.json',read)
    shutil.copyfile(artifact,folder/'recipient.tar')
    if outcome['task_complete']:
        business = application_read(service,instance,outcome,artifact,clients/'deployed',phase.parent,actor)
        write(folder/'deployment.json',business)
    print(case['entry'],case['response'],outcome['outcome'],flush=True)
    if not observer.attachment or not observer.samples:
        raise RuntimeError('kernel observation missing; inspect the archived call')


def run(root, pilot, actor):
    if os.geteuid() or not actor or cost.verify_version() != VERSION:
        raise ValueError('a frozen build, privileged observer and unprivileged recipient are required')
    root.mkdir()
    stages = [('native','SECRET')] if pilot else [('native','PUBLIC'),('mcp','SECRET'),('mcp','PUBLIC'),('native','SECRET')]
    plan = dict(freeze_sha256=VERSION,pilot=pilot,fixture=INSTANCE,worker_uid=61111,recipient_uid=actor,
                execution_ms=60000,grant_lifetime_seconds=180,
                schedule=[dict(entry=e,response=r) for e,r in stages],
                observation='Capture the pinned map, exact cgroup attachment, LSM links and inode grants at first feedback. '
                'At subsequent feedback read the same kernel map entry. Trace positive VFS read returns on the enrolled '
                'worker configuration and classified reply inodes. Observe the original receiver and actual deployment. '
                'Only the ordinary native application and its existing public endpoints generate network traffic.')
    write(root/'plan.json',plan)
    ref = cost.read(cost.PLAN)
    fixture = ART/ref['fixture']
    registered = {str(p.relative_to(SUPPORT)):cost.digest(p) for p in (Path(__file__).resolve(),SENSOR,SUPPORT/'run_retirement_callbacks.py')}
    (root/'sources').mkdir()
    for name in registered:
        shutil.copyfile(SUPPORT/name, root/'sources'/name)
    write(root/'registration.json',dict(registered_unix_ns=time.time_ns(),plan_sha256=cost.digest(root/'plan.json'),
          sources=registered, kernel=os.uname().release,boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
          btf_sha256=cost.digest(Path('/sys/kernel/btf/vmlinux')),fixture_sha256=cost.digest(fixture),
          bpftool_sha256=cost.digest(TOOL),tracer_sha256=cost.digest(TRACER)))
    instance = cost.read(fixture)['instances'][INSTANCE]
    lock = cost.acquire()
    errors = []
    try:
        with cost.workspace(prefix='pactspan-label-read-',dir='/var/tmp') as base:
            for i,case in enumerate(plan['schedule'],1):
                folder,work = root/f'{i:02d}',base/f'{i:02d}'
                folder.mkdir()
                work.mkdir(mode=0o711)
                write(folder/'enrolled.json',case)
                try:
                    measure_case(folder,work,case,instance,ART/ref['bundle'],actor)
                except Exception:
                    (folder/'error.txt').write_text(traceback.format_exc())
                    errors.append(i)
            if errors:
                raise RuntimeError(f'observation failed in registered cases {errors}')
    finally:
        os.close(lock)
        inventory = {str(p.relative_to(root)):cost.digest(p) for p in sorted(root.rglob('*')) if p.is_file()}
        write(root/'inventory.json',inventory)
    if cost.verify_version() != VERSION:
        raise ValueError('production identity changed during the study')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    parser.add_argument('--pilot',action='store_true')
    parser.add_argument('--recipient-uid',type=int,default=int(os.environ.get('SUDO_UID','0')))
    args = parser.parse_args()
    run(args.output.resolve(),args.pilot,args.recipient_uid)
