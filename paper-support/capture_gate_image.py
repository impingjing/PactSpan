"""Read libbpf's relocated instruction image of the frozen, unattached egress program."""
import argparse
import ctypes as ct
import hashlib
import json
from pathlib import Path
import platform
import shlex
import struct
import subprocess
import sys
import time


FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
OBJECT = '84434e7f4aeb22ddb4540b2907cb960f959f7e9dbc9b5ccb3134e1c0a037eaa2'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def capture(raw):
    if sha(raw) != OBJECT or sys.byteorder != 'little':
        raise ValueError('expected the registered little-endian BPF object')
    lib = ct.CDLL('libbpf.so.1', use_errno=True)
    ptr, size, integer, text = ct.c_void_p, ct.c_size_t, ct.c_int, ct.c_char_p
    def function(name, result, *args):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
        return fn

    open_object = function('bpf_object__open_mem', ptr, ptr, size, ptr)
    error = function('libbpf_get_error', ct.c_long, ptr)
    close_object = function('bpf_object__close', None, ptr)
    next_program = function('bpf_object__next_program', ptr, ptr, ptr)
    program_name = function('bpf_program__name', text, ptr)
    autoload = function('bpf_program__set_autoload', integer, ptr, ct.c_bool)
    load = function('bpf_object__load', integer, ptr)
    program_fd = function('bpf_program__fd', integer, ptr)
    instructions = function('bpf_program__insns', ptr, ptr)
    count = function('bpf_program__insn_cnt', size, ptr)
    next_map = function('bpf_object__next_map', ptr, ptr, ptr)
    map_fd = function('bpf_map__fd', integer, ptr)
    map_name = function('bpf_map__name', text, ptr)
    info = function('bpf_obj_get_info_by_fd', integer, integer, ptr, ct.POINTER(ct.c_uint32))
    version = function('libbpf_version_string', text)

    def kernel_info(fd, length):
        data = ct.create_string_buffer(length)
        used = ct.c_uint32(length)
        if info(fd, data, ct.byref(used)) != 0 or used.value < length:
            raise OSError(ct.get_errno(), 'kernel object information unavailable')
        return data.raw

    memory = ct.create_string_buffer(raw)
    obj = open_object(memory, len(raw), None)
    if not obj or error(obj):
        raise OSError(ct.get_errno(), 'libbpf object open failed')
    try:
        chosen = None
        prog = next_program(obj, None)
        while prog:
            selected = program_name(prog) == b'ff_egress'
            if autoload(prog, selected):
                raise RuntimeError('could not select the registered program')
            if selected:
                chosen = prog
            prog = next_program(obj, prog)
        if not chosen or load(obj):
            raise OSError(ct.get_errno(), 'libbpf load failed')
        image = ct.string_at(instructions(chosen), count(chosen) * 8)
        typ, program_id, tag = struct.unpack('<II8s', kernel_info(program_fd(chosen), 16))
        maps = []
        handle = next_map(obj, None)
        while handle:
            fd = map_fd(handle)
            if fd >= 0:
                kind, kernel_id, key_bytes, value_bytes = struct.unpack('<IIII', kernel_info(fd, 16))
                maps.append(dict(fd=fd, name=map_name(handle).decode(), type=kind, id=kernel_id,
                                 key_bytes=key_bytes, value_bytes=value_bytes))
            handle = next_map(obj, handle)
        return dict(kernel=platform.release(), boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    libbpf=version().decode(), object_sha256=sha(raw), program_type=typ, program_id=program_id,
                    kernel_tag=tag.hex(), instructions_hex=image.hex(), maps=maps)
    finally:
        close_object(obj)


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write('\n')


def measure(output, config, peer):
    source = Path(__file__).resolve()
    art = source.parents[1] / 'artifacts'
    manifest = (art / 'records/final-custody-20261122/freeze.json').read_bytes()
    program = (art / 'build/flowfence.bpf.o').read_bytes()
    if sha(manifest) != FREEZE or json.loads(manifest)['files']['build/flowfence.bpf.o'] != sha(program) or sha(program) != OBJECT:
        raise ValueError('production identity differs')
    output.mkdir()
    save(output/'registration.json', dict(freeze_sha256=FREEZE, object_sha256=OBJECT,
        reader_sha256=sha(source.read_bytes()), registered_unix_ns=time.time_ns(), peer=peer,
        question='Which instruction bytes and map identities does libbpf supply on the two enrolled kernels?',
        procedure='Load only ff_egress into a fresh kernel object, without attaching or running it. '
                  'Read its loader image, map metadata and kernel tag; close the object before returning.'))
    worker = ['sudo', '-n', 'python3', '-B', '-c', source.read_text(), '--read-image']
    ssh = ['ssh','-T','-F',str(config.resolve()),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
           '-o','ConnectTimeout=8',peer]
    for name, argv in [('primary',worker), ('peer',ssh + [shlex.join(worker)])]:
        started = time.time_ns()
        result = subprocess.run(argv, input=program, capture_output=True, timeout=60)
        (output/(name+'.json')).write_bytes(result.stdout)
        (output/(name+'.log')).write_bytes(result.stderr)
        save(output/(name+'-status.json'), dict(started_unix_ns=started, ended_unix_ns=time.time_ns(), exit=result.returncode))
        result.check_returncode()
        observed = json.loads(result.stdout)
        print(name, observed['kernel'], observed['kernel_tag'], flush=True)
    save(output/'inventory.json', {p.name:sha(p.read_bytes()) for p in sorted(output.iterdir())})


if __name__ == '__main__':
    if sys.argv[1:] == ['--read-image']:
        print(json.dumps(capture(sys.stdin.buffer.read(4 * 1024 * 1024)), sort_keys=True))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('output', type=Path)
        parser.add_argument('--ssh-config', required=True, type=Path)
        parser.add_argument('--peer', default='liuwj-kernel')
        args = parser.parse_args()
        measure(args.output, args.ssh_config, args.peer)
