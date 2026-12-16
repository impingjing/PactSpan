"""Check the frozen ELF, the two loaded images and the gate's conditional return values."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

from gate_verdict import Environment, PROPERTIES, PublicInput, check, decode, verdicts


HERE = Path(__file__).resolve().parent
ART = HERE.parent / 'artifacts'
FREEZE = '1e9a78dd3772c1b0fdfb3f4cff420a7a954e73a1f2d7d3ac8dc8e5e3136fb137'
PRIOR = '17d11d00d25cb4753f1657a4c9c529e6bd2f455289e12fc604347fe3f42033b7'
TEST_RUN = ART / 'results/final-packet-gate-20261122'
SECTION = 'cgroup_skb/egress'
STRUCT_MAP = {'observations': 'ff_observation', 'domains': 'ff_domain', 'effect_leases': 'ff_effect_lease',
              'effect_closes': 'ff_effect_close', 'endpoint_key': 'ff_endpoint'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    return sha(path.read_bytes())


def read(path, expected=None):
    data = path.read_bytes()
    check(expected is None or sha(data) == expected, 'digest mismatch for ' + str(path))
    return json.loads(data)


def section(path):
    result, = json.loads(subprocess.check_output(['llvm-readelf', '--elf-output-style=JSON', '-S', '-s', '-r', path]))
    sections = {s['Section']['Name']['Name']: s['Section'] for s in result['Sections']}
    text, rel = sections[SECTION], sections['.rel' + SECTION]
    fn, = [i['Symbol'] for i in result['Symbols'] if i['Symbol']['Section']['Name'] == SECTION
           and i['Symbol']['Type']['Name'] == 'Function']
    check(fn['Name']['Name'] == 'ff_egress' and fn['Value'] == 0 and fn['Size'] == text['Size']
          and rel['Info'] == text['Index'] and text['Type']['Name'] == 'SHT_PROGBITS', 'unexpected function extent')
    frozen = path.read_bytes()[text['Offset']:text['Offset'] + text['Size']]
    canonical = bytearray(frozen)
    bindings = {}
    entries, = [r['Relocs'] for r in result['Relocations'] if r['SectionIndex'] == rel['Index']]
    for row in entries:
        reloc = row['Relocation']
        start = reloc['Offset']
        op, regs, off, imm, extra = struct.unpack_from('<BBhiQ', frozen, start)
        check(start % 8 == 0 and reloc['Type']['Name'] == 'R_BPF_64_64' and (op, regs >> 4, off, imm, extra)
              == (0x18, 0, 0, 0, 0) and start // 8 not in bindings, 'unexpected ELF map relocation')
        bindings[start // 8] = reloc['Symbol']['Name']
        canonical[start + 1] |= 0x10
    return bytes(canonical), bindings


def abi_for(obj, header):
    def constant(name):
        found, = re.findall(r'\b' + name + r'\s*=\s*(\d+)\b', header.read_text())
        return int(found)
    types = json.loads(subprocess.check_output(['bpftool', '-j', 'btf', 'dump', 'file', obj, 'format', 'raw']))['types']
    by_name = {t['name']: t for t in types if t['kind'] == 'STRUCT'}
    by_id = {t['id']: t for t in types}
    # Ring-buffer reservations use an untyped map. Its record size survives in DWARF.
    debug = subprocess.check_output(['llvm-dwarfdump', '--name=ff_event', obj], text=True)
    event_size, = re.findall(r'DW_AT_byte_size\s+\((0x[0-9a-f]+)\)', debug)
    sizes = {'lost_events': 8, 'endpoints': 4, 'event_record': int(event_size, 16)}
    fields = {}
    for region, name in STRUCT_MAP.items():
        typ = by_name[name]
        sizes[region] = typ['size']
        fields[region] = {}
        for m in typ['members']:
            member = by_id[m['type_id']]
            while member['kind'] in ('TYPEDEF', 'CONST', 'VOLATILE'):
                member = by_id[member['type_id']]
            if member['kind'] == 'INT':
                check(m['bits_offset'] % 8 == 0 and 'bitfield_size' not in m
                      and member['nr_bits'] == 8 * member['size'], 'unexpected BTF field')
                fields[region][m['bits_offset'] // 8, member['size']] = m['name']
    endpoint = {v: k for k, v in fields['endpoint_key'].items()}
    check(endpoint.get('cgroup') == (0, 8) and set(endpoint) == {'addr', 'cgroup', 'port', 'pad'},
          'unexpected endpoint identity layout')
    return dict(full=constant('FF_FULL'), secret=constant('FF_SECRET'), fields=fields, sizes=sizes, endpoint=endpoint)


def bind_loaded(capture, canonical, bindings, abi):
    raw = bytearray.fromhex(capture['instructions_hex'])
    maps = {m['fd']: m for m in capture['maps']}
    check(len(maps) == len(capture['maps']) == len({m['id'] for m in maps.values()})
          == len({m['name'] for m in maps.values()}), 'map identities alias')
    check(len(raw) == len(canonical) and capture['program_type'] == 8 and capture['program_id'] > 0,
          'different program type or instruction length')
    bound = []
    for pc, name in sorted(bindings.items()):
        pos = 8 * pc + 4
        fd, = struct.unpack_from('<i', raw, pos)
        m = maps[fd]
        shape = (1, 8, abi['sizes'].get(name))
        if name == 'events':
            shape = (27, 0, 0)
        if name == 'lost_events':
            shape = (2, 4, 8)
        if name == 'endpoints':
            shape = (1, abi['sizes']['endpoint_key'], abi['sizes']['endpoints'])
        check(m['name'] == name and m['id'] > 0 and (m['type'], m['key_bytes'], m['value_bytes']) == shape,
              f'map identity or shape differs at instruction {pc}')
        bound.append(dict(pc=pc, map=name, kernel_map_id=m['id']))
        raw[pos:pos+4] = bytes(4)
    check(raw == canonical and capture['kernel_tag'] == hashlib.sha1(raw).hexdigest()[:16],
          'loader image differs from ELF or kernel tag')
    return bound


def positive_controls(raw, platform, states):
    for run, compared, state in zip(raw['results'], platform['comparisons'], states, strict=True):
        check(run['generation'] == compared['generation'] == state['generation'] and
              run['entry'] == compared['entry'] == state['entry'] and
              compared['verdicts'] == {'before_read': [1, 1], 'after_read': [0, 0], 'unbound': 0},
              'test-run inputs or decisions differ')
        rows = [json.loads(s) for s in run['stdout'].splitlines()]
        before = [r for r in rows if r.get('point') == 'before_read']
        after = [r for r in rows if r.get('point') == 'after_read']
        ports = tuple(state['fields'][8:10])
        for i, (pub, private, expected) in enumerate(zip(before, after, compared['header_sha256'], strict=True)):
            frame = bytes.fromhex(pub['input_hex'])
            check(sha(frame) == expected and frame == bytes.fromhex(private['input_hex']) and
                  pub['port'] == ports[i] and (pub['verdict'], private['verdict']) == (1, 0),
                  'paired kernel and reference bytes differ')
            yield dict(entry=run['entry'], generation=run['generation'], header_sha256=expected,
                       port=ports[i], kernel_public=1, kernel_secret=0), PublicInput(frame[14:], bytes((127, 0, 0, 1)), ports)


def verify(root):
    manifest = read(ART / 'records/final-custody-20261122/freeze.json', FREEZE)['files']
    obj, header = ART / 'build/flowfence.bpf.o', ART / 'include/flowfence.h'
    for path in (obj, header):
        check(digest(path) == manifest[str(path.relative_to(ART))], 'production freeze differs')
    prior = read(TEST_RUN.with_name(TEST_RUN.name + '-oracle.json'), PRIOR)
    check(prior['freeze_sha256'] == FREEZE and prior['status'] == 'verified'
          and prior['verifier_sha256'] == digest(HERE/'check_packet_gate.py'), 'prior decisions from a different program')
    old_files = read(TEST_RUN/'inventory.json', prior['inventory_sha256'])
    states = read(TEST_RUN/'states.json', old_files['states.json'])
    inventory = read(root/'inventory.json')
    check(set(inventory) == {'registration.json', 'primary-status.json', 'peer-status.json',
                            'primary.json', 'peer.json', 'primary.log', 'peer.log'}, 'missing capture evidence')
    for name, expected in inventory.items():
        check(digest(root/name) == expected, 'capture input changed: ' + name)
    reg = read(root/'registration.json')
    check(reg['freeze_sha256'] == FREEZE and reg['object_sha256'] == digest(obj) and
          reg['reader_sha256'] == digest(HERE/'capture_gate_image.py'), 'unregistered image reader')
    canonical, bindings = section(obj)
    abi = abi_for(obj, header)
    check(abi['full'] == 0 and abi['secret'] == 8, 'unexpected label or mode convention')
    code = decode(canonical)
    check({pc for pc, ins in code[0].items() if ins.op == 0x18 and ins.src == 1} == set(bindings), 'unnamed pseudo map')
    properties = []
    for prop, meaning in PROPERTIES.items():
        result = verdicts(code, bindings, Environment(prop, abi))
        check(result == ([0, 1] if prop == 'unrestricted' else [0]), 'unresolved property ' + prop)
        properties.append(dict(property=prop, observation=meaning, returns=result))
    platforms = {}
    for role in ('primary', 'peer'):
        report = prior['platforms'][role]
        img = read(root/(role + '.json'))
        status = read(root/(role + '-status.json'))
        check(status['exit'] == 0 and reg['registered_unix_ns'] <= status['started_unix_ns'] <= status['ended_unix_ns']
              and img['kernel'] == report['kernel'] and img['object_sha256'] == digest(obj), 'load did not match enrollment')
        assigned = bind_loaded(img, canonical, bindings, abi)
        check(all(x['tag'] == img['kernel_tag'] for x in report['comparisons']), 'attached program tag differs')
        raw = read(TEST_RUN/(role + '.json'), old_files[role + '.json'])
        controls = []
        for rec, public in positive_controls(raw, report, states):
            rec['public_returns'] = verdicts(code, bindings, Environment('public', abi, public))
            check(rec['public_returns'] == [1], 'the approved header has unresolved outcomes')
            controls.append(rec)
        check(len(controls) == 4 and {r['entry'] for r in controls} == {'native', 'mcp'}, 'incomplete live controls')
        platforms[role] = dict(kernel=img['kernel'], boot_id=img['boot_id'], libbpf=img['libbpf'],
                               load_program_id=img['program_id'], kernel_tag=img['kernel_tag'],
                               image_sha256=sha(bytes.fromhex(img['instructions_hex'])), map_bindings=assigned,
                               controls=controls, same_boot_as_test_run=img['boot_id'] == report['boot_id'])
    check(platforms['primary']['boot_id'] != platforms['peer']['boot_id'] and
          platforms['primary']['kernel'] != platforms['peer']['kernel'], 'two platforms required')
    return dict(status='verified', freeze_sha256=FREEZE, object_sha256=digest(obj),
                header_sha256=digest(header), normalized_sha256=sha(canonical),
                instruction_slots=len(canonical)//8, decoded_instructions=len(code[0]),
                map_relocations=len(bindings), distinct_maps=len(set(bindings.values())),
                properties=properties, platforms=platforms, packet_test_report_sha256=PRIOR,
                inventory_sha256=digest(root/'inventory.json'), registration_sha256=digest(root/'registration.json'),
                capture_sha256=reg['reader_sha256'], verifier_sha256=digest(Path(__file__)),
                interpreter_sha256=digest(HERE/'gate_verdict.py'),
                scope='Post-relocation loader instructions. Full mode and named sampled observations, '
                      'with faithful BPF instruction, helper and map semantics. Public controls assume their '
                      'registered open domain, matching endpoint, live lease and successful packet reads. '
                      'Verdicts concern this invocation. They do not count delivery or time an earlier open gate.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('images', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.images)
    with args.output.open('x') as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write('\n')
    print('Verified both relocated gate images, conditional return bounds and registered public controls.')
