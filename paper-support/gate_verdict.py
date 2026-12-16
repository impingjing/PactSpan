"""Forward interpretation of the instructions in PactSpan's frozen socket gate.

Each state denotes a set of concrete register and stack values. Unknown tests
follow both edges. Only the explicitly named Full-mode observations constrain
authorization memory. Audit reads and allocation outcomes remain arbitrary.
"""
from collections import namedtuple
from dataclasses import dataclass
from enum import Enum, auto
from graphlib import TopologicalSorter
import struct


class Scalar(Enum):
    ANY = auto()
    SOCKET = auto()
    CLOCK = auto()
    EXPIRY = auto()
    NONZERO32 = auto()
    SECRET_BIT_SET = auto()


ANY = Scalar.ANY
U32 = 2**32 - 1
U64 = 2**64 - 1
Pointer = namedtuple('Pointer', 'region offset', defaults=[0])
Instruction = namedtuple('Instruction', 'op dst src offset imm')
TESTS = {0x15, 0x16, 0x55, 0x56, 0x3d, 0xa6, 0xad}
ALU = {0x04, 0x0c, 0x07, 0x44, 0x4c, 0x54, 0x64, 0x9f, 0xb4, 0xb7, 0xbc, 0xbf}
LOAD = {0x61: 4, 0x71: 1, 0x79: 8}
STORE = {0x63: 4, 0x7b: 8, 0xdb: 8}
HELPERS = {1, 5, 26, 79, 80, 131, 132}
PROPERTIES = {
    'secret': 'Full domain has the SECRET bit set when its label is sampled',
    'missing_domain': 'socket domain lookup returns no entry',
    'missing_lease': 'socket lease lookup returns no entry',
    'close_error': 'the matched lease has a nonzero close-error latch',
    'closed': 'the socket close lookup observes a published close',
    'no_version': 'the matched domain has version zero',
    'expired': 'the sampled clock is at or beyond the matched domain expiry',
    'missing_endpoint': 'the computed endpoint key has no entry',
    'unrestricted': 'socket domain is Full when present, with no other policy assumptions',
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def decode(image):
    raw = list(struct.iter_unpack('<BBhi', image))
    program, successors = {}, {}
    pc = 0
    while pc < len(raw):
        op, regs, off, imm = raw[pc]
        dst, src = regs & 15, regs >> 4
        check(dst <= 10 and src <= 10, 'invalid BPF register')
        step = 1
        if op == 0x18:
            high = raw[pc + 1]
            check(high[:3] == (0, 0, 0) and src in (0, 1), 'invalid wide immediate')
            imm = ((high[3] & U32) << 32) | (imm & U32)
            step = 2
        else:
            check(op in TESTS | ALU | LOAD.keys() | STORE.keys() | {5, 0x85, 0x95},
                  f'unsupported instruction {op:#x} at {pc}')
        if op == 0x85:
            check(src == 0 and imm in HELPERS, 'unexpected helper')
        if op == 0xdb:
            check(imm in (0, 1), 'unexpected atomic operation')
        program[pc] = Instruction(op, dst, src, off, imm)
        if op == 0x95:
            edges = ()
        elif op == 5:
            edges = (pc + 1 + off,)
        elif op in TESTS:
            edges = (pc + 1, pc + 1 + off)
        else:
            edges = (pc + step,)
        successors[pc] = edges
        pc += step
    graph = TopologicalSorter()
    for pc, edges in successors.items():
        graph.add(pc)
        for dest in edges:
            check(dest in program, 'branch outside code or into wide immediate')
            graph.add(dest, pc)
    order = tuple(graph.static_order())
    reached = {0}
    for pc in order:
        check(pc in reached, 'unreachable code in input section')
        reached.update(successors[pc])
    return program, successors, order


def read_stack(stack, offset, size):
    check(-512 <= offset < offset + size <= 0, 'stack read outside frame')
    concrete = {}
    for start, width, value in stack:
        if (start, width) == (offset, size):
            return value
        if width == 1 and isinstance(value, int):
            concrete[start] = value
    try:
        return int.from_bytes(bytes(concrete[pos] for pos in range(offset, offset + size)), 'little')
    except KeyError:
        return ANY


def write_stack(stack, offset, size, value):
    check(-512 <= offset < offset + size <= 0, 'stack write outside frame')
    cells = [c for c in stack if c[0] + c[1] <= offset or c[0] >= offset + size]
    if isinstance(value, int):
        for i in range(size):
            cells.append((offset + i, 1, (value >> (8*i)) & 255))
    elif size in (4, 8):
        retained = narrow(value) if size == 4 else value
        if retained != ANY:
            cells.append((offset, size, retained))
    return tuple(sorted(cells))


def ptr(base, displacement=0):
    check(isinstance(base, Pointer), 'unresolved memory address')
    return Pointer(base.region, base.offset + displacement)


def narrow(value):
    if isinstance(value, int):
        return value & U32
    if value in (Scalar.NONZERO32, Scalar.SECRET_BIT_SET):
        return value
    return ANY


@dataclass(frozen=True)
class PublicInput:
    packet: bytes  # The network-layer portion of an archived test-run input.
    address: bytes
    ports: tuple


class Environment:
    def __init__(self, condition, abi, public=None):
        check(condition in PROPERTIES or (condition == 'public' and public), 'unknown property')
        self.condition = condition
        self.abi = abi
        self.public = public

    def read(self, address, size):
        region, offset = address
        if region == 'ctx':
            return ANY
        check(region in self.abi['sizes'] and 0 <= offset <= self.abi['sizes'][region] - size,
              f'invalid {region} read')
        field = self.abi['fields'].get(region, {}).get((offset, size))
        if region == 'domains':
            if field == 'mode':
                return self.abi['full']
            if field == 'expires_ns':
                return Scalar.EXPIRY
            if field == 'version':
                if self.public:
                    return Scalar.NONZERO32
                if self.condition == 'no_version':
                    return 0
            if field == 'label':
                if self.public:
                    return 0
                if self.condition == 'secret':
                    return Scalar.SECRET_BIT_SET
        if region == 'effect_leases' and field == 'close_error':
            if self.public:
                return 0
            if self.condition == 'close_error':
                return Scalar.NONZERO32
        return ANY

    def write_audit(self, address, size):
        region, offset = address
        check(region in self.abi['sizes'] and 0 <= offset <= self.abi['sizes'][region] - size,
              'out-of-bounds write')
        field = self.abi['fields'].get(region, {}).get((offset, size))
        check(region in ('observations', 'lost_events', 'event_record') or
              (region == 'effect_leases' and field in ('public_seen', 'public_emitted', 'public_skipped')),
              'write could affect a policy observation')

    def lookup(self, handle, key, stack):
        check(isinstance(handle, Pointer) and handle.region.startswith('map:') and handle.offset == 0
              and isinstance(key, Pointer) and key.region == 'stack', 'unexpected lookup arguments')
        name = handle.region[4:]
        if name == 'lost_events':
            check(read_stack(stack, key.offset, 4) == 0, 'unexpected audit counter key')
        else:
            check(name in ('domains', 'observations', 'effect_leases', 'effect_closes', 'endpoints')
                  and read_stack(stack, key.offset, 8) == Scalar.SOCKET, 'incorrect socket key provenance')
        if (name, self.condition) in {('domains', 'missing_domain'), ('effect_leases', 'missing_lease'),
                                     ('endpoints', 'missing_endpoint')}:
            return (0,)
        if self.public and name == 'effect_closes':
            return (0,)
        value = Pointer(name)
        if self.public and name == 'endpoints':
            layout = self.abi['endpoint']
            def get(field):
                offset, width = layout[field]
                return read_stack(stack, key.offset + offset, width)
            selected = (get('addr'), get('port'), get('pad'))
            permitted = {(int.from_bytes(self.public.address, 'little'),
                          int.from_bytes(port.to_bytes(2, 'big'), 'little'), 0) for port in self.public.ports}
            if any(not isinstance(n, int) for n in selected):
                return (0, value)
            return (value,) if selected in permitted else (0,)
        if (name == 'effect_closes' and self.condition == 'closed') or (
                self.public and name in ('domains', 'effect_leases')):
            return (value,)
        return (0, value)

    def helper(self, number, r, stack):
        if number == 1:
            return self.lookup(r[1], r[2], stack), stack
        if number == 79:
            check(r[1] == Pointer('ctx'), 'socket identity not derived from this packet')
            return (Scalar.SOCKET,), stack
        if number == 5:
            return (Scalar.CLOCK,), stack
        if number == 26:
            dest, size = ptr(r[3]), r[4]
            check(r[1] == Pointer('ctx') and dest.region == 'stack' and isinstance(size, int) and size > 0,
                  'unresolved packet copy')
            value, result = ANY, ANY
            if self.public and isinstance(r[2], int):
                offset = r[2] & U32
                data = self.public.packet[offset:offset+size]
                value, result = (int.from_bytes(data, 'little'), 0) if len(data) == size else (ANY, Scalar.NONZERO32)
            return (result,), write_stack(stack, dest.offset, size, value)
        if number == 131:
            check(r[1] == Pointer('map:events') and r[2] == self.abi['sizes']['event_record']
                  and r[3] == 0, 'unexpected audit allocation')
            return (0, Pointer('event_record')), stack
        if number == 132:
            check(r[1] == Pointer('event_record') and r[2] == 0, 'unexpected audit submission')
        else:
            check(number == 80, 'unexpected helper')
        return (ANY,), stack


def alu(ins, dst, src, secret):
    op, imm = ins.op, ins.imm
    arg = src if op & 8 else imm
    if op == 0xbf:
        return src
    if op == 0xbc:
        return narrow(src)
    if op in (0xb4, 0xb7):
        return imm & (U32 if op == 0xb4 else U64)
    if op == 0x07 and isinstance(dst, Pointer):
        return ptr(dst, imm)
    if op == 0x54 and dst == Scalar.SECRET_BIT_SET and imm == secret:
        return secret
    if not (isinstance(dst, int) and isinstance(arg, int)):
        return ANY
    if op in (0x04, 0x0c, 0x07):
        return (dst + arg) & (U64 if op == 0x07 else U32)
    if op in (0x44, 0x4c):
        return (dst | arg) & U32
    if op == 0x54:
        return dst & arg & U32
    if op == 0x64:
        return (dst << (arg & 31)) & U32
    check(op == 0x9f, 'unknown ALU operation')
    return dst % arg if arg else dst


def test(ins, dst, src, env):
    op = ins.op
    bits = U32 if op & 7 == 6 else U64
    arg = src if op & 8 else ins.imm & bits
    if isinstance(dst, int) and isinstance(arg, int):
        left, right = dst & bits, arg & bits
        return {0x10: left == right, 0x50: left != right, 0x30: left >= right, 0xa0: left < right}[op & 0xf0]
    if arg == 0 and op in (0x15, 0x16, 0x55, 0x56):
        if dst in (Scalar.NONZERO32, Scalar.SECRET_BIT_SET) or (bits == U64 and isinstance(dst, Pointer)):
            return op in (0x55, 0x56)
    if (op, dst, arg) == (0xad, Scalar.CLOCK, Scalar.EXPIRY):
        if env.condition == 'expired':
            return False
        if env.public:
            return True
    return None


def verdicts(decoded, relocations, env):
    program, successors, order = decoded
    initial = [ANY] * 11
    initial[1], initial[10] = Pointer('ctx'), Pointer('stack')
    incoming = {pc: set() for pc in order}
    incoming[0].add((tuple(initial), ()))
    exits = set()
    for pc in order:
        ins = program[pc]
        op, d, s = ins.op, ins.dst, ins.src
        for regs, stack in incoming.pop(pc):
            r, edges = list(regs), successors[pc]
            if op == 0x95:
                check(isinstance(r[0], int) and r[0] in (0, 1), 'exit has an unresolved value')
                exits.add(r[0])
                continue
            if op == 0x85:
                choices, stack = env.helper(ins.imm, r, stack)
                r[1:6] = [ANY] * 5
                for result in choices:
                    r[0] = result
                    incoming[edges[0]].add((tuple(r), stack))
                continue
            if op == 0x18:
                r[d] = Pointer('map:' + relocations[pc]) if s == 1 else ins.imm
            elif op in LOAD:
                addr = ptr(r[s], ins.offset)
                r[d] = read_stack(stack, addr.offset, LOAD[op]) if addr.region == 'stack' else env.read(addr, LOAD[op])
            elif op in STORE:
                addr = ptr(r[d], ins.offset)
                if addr.region == 'stack':
                    check(op != 0xdb, 'unknown stack atomic')
                    stack = write_stack(stack, addr.offset, STORE[op], r[s])
                else:
                    env.write_audit(addr, STORE[op])
                if op == 0xdb and ins.imm == 1:
                    r[s] = ANY
            elif op in ALU:
                r[d] = alu(ins, r[d], r[s], env.abi['secret'])
            elif op in TESTS:
                taken = test(ins, r[d], r[s], env)
                if taken is not None:
                    edges = (edges[int(taken)],)
            else:
                check(op == 5, 'unexpected instruction')
            for edge in edges:
                incoming[edge].add((tuple(r), stack))
    check(exits, 'no reachable exit')
    return sorted(exits)
