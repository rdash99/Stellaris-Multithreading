import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_image import DEFAULT_BINARY, LINUX_4_6_2_SHA256, ElfImage

UNITY = 100000
UNITY_BYTES = struct.pack('<q', UNITY)
PRODUCT_LIMITS = (0x16a09e666, 0x16a09e667)
PRODUCT_BIAS = 0xb504f333
HUNDRED_THOUSANDTH = 0x29f16b11c6d1e109
RIP_WIDE_READ = re.compile(rb'(?=[\x48\x4c][\x8d\x8b\x3b\x39][\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....))', re.S)
UNITY_IMMEDIATE = re.compile(rb'(?=(?:[\x48\x49]\x81[\xf8-\xff]|\x48\x3d)\xa0\x86\x01\x00)', re.S)
FIXTURE_MAGIC = b'SMTRSCL1'
LOAD_WINDOW = 12
MEMORY, REGISTER, IMMEDIATE = capstone.CS_OP_MEM, capstone.CS_OP_REG, capstone.CS_OP_IMM

ENTRY_CONTRACT = (
    r'mov rax, qword ptr \[rsp\]',
    r'mov rax, qword ptr \[rax\]',
    r'mov (?P<count>r\d+)d, dword ptr \[rax \+ 0xc\]',
    r'test (?P=count)d, (?P=count)d',
    r'jle 0x[0-9a-f]+',
)
EXIT_CONTRACT = (r'add rsp, (?P<frame>0x[0-9a-f]+)', r'pop rbx', r'pop r12', r'pop r13', r'pop r14', r'pop r15', r'pop rbp', r'ret')
ELEMENT_READS = ('mov rcx, qword ptr [r13]', 'mov rcx, qword ptr [rcx]')


def fail(message):
    raise SystemExit(f'resource_scale_elf: {message}')


def text(instruction):
    return f'{instruction.mnemonic} {instruction.op_str}'.strip()


def target_of(instruction):
    if instruction.mnemonic.startswith('j') and instruction.operands[0].type == IMMEDIATE:
        return instruction.operands[0].imm
    return None


class Discovery:
    def __init__(self, image):
        self.image = image

    def constant(self, address):
        segment = self.image.segment_of(address)
        if segment is None or address + 8 > segment.address + segment.file_size:
            return None
        return self.image.signed_qword(address)

    def functions_naming_unity(self):
        found, globals_ = set(), {}
        for base, code in self.image.code_chunks():
            for match in RIP_WIDE_READ.finditer(code):
                site = base + match.start()
                target = site + 7 + struct.unpack('<i', match.group(1))[0]
                if target % 8 or self.constant_bytes(target) != UNITY_BYTES:
                    continue
                span = self.image.enclosing(site)
                if span:
                    found.add(span)
                    globals_[target] = globals_.get(target, 0) + 1
            for match in UNITY_IMMEDIATE.finditer(code):
                span = self.image.enclosing(base + match.start())
                if span:
                    found.add(span)
        return sorted(found), globals_

    def constant_bytes(self, address):
        segment = self.image.segment_of(address)
        if segment is None or segment.executable or address + 8 > segment.address + segment.file_size:
            return None
        return self.image.read(address, 8)

    def held_addresses(self, listing):
        held = {}
        for instruction in listing:
            if instruction.mnemonic == 'lea' and instruction.operands[1].mem.base == x86.X86_REG_RIP:
                held.setdefault(instruction.operands[0].reg, set()).add(self.image.rip_target(instruction))
        return held

    def is_unity(self, instruction, operand, held):
        if operand.type == IMMEDIATE:
            return operand.imm == UNITY
        if operand.type != MEMORY:
            return False
        if operand.mem.base == x86.X86_REG_RIP:
            return self.constant(self.image.rip_target(instruction)) == UNITY
        return not operand.mem.disp and not operand.mem.index and \
            any(self.constant(a) == UNITY for a in held.get(operand.mem.base, ()))

    def kernels(self, span):
        listing = [i for i in self.image.instructions(*span) if i.mnemonic != 'nop']
        held = self.held_addresses(listing)
        found = []
        for n, instruction in enumerate(listing[:-3]):
            if instruction.mnemonic != 'cmp' or instruction.operands[0].type != REGISTER or \
                    not self.is_unity(instruction, instruction.operands[1], held):
                continue
            if listing[n + 1].mnemonic != 'je' or listing[n + 2].mnemonic not in ('cmp', 'test') or \
                    listing[n + 3].mnemonic not in ('jle', 'jg'):
                continue
            factor = instruction.operands[0].reg
            load = next((x for x in reversed(listing[max(0, n - LOAD_WINDOW):n])
                         if x.mnemonic == 'mov' and x.operands[0].type == REGISTER and x.operands[0].reg == factor), None)
            found.append(dict(at=n, indexed=load is not None and load.operands[1].type == MEMORY and
                              load.operands[1].mem.index != 0 and load.operands[1].mem.scale == 8))
        return listing, found

    def describe(self, span, listing, kernel):
        at = kernel['at']
        guard = next((n for n in range(at, -1, -1)
                      if listing[n].mnemonic == 'jle' and target_of(listing[n]) > listing[at].address), None)
        if guard is None or not kernel['indexed']:
            fail(f'{span[0]:#x}: the scaling loop is not guarded by its count')
        leave = target_of(listing[guard])
        body = [i for i in listing[guard:] if i.address < leave]
        immediates = {o.imm for i in body for o in i.operands if o.type == IMMEDIATE}
        everywhere = {o.imm for i in listing for o in i.operands if o.type == IMMEDIATE}
        if not immediates & set(PRODUCT_LIMITS) and not everywhere & set(PRODUCT_LIMITS) or \
                PRODUCT_BIAS not in everywhere or HUNDRED_THOUSANDTH not in everywhere:
            fail(f'{span[0]:#x}: the fixed-point product has other bounds')
        if any(i.mnemonic == 'call' for i in body):
            fail(f'{span[0]:#x}: the scaling loop calls something')
        index = {i.address: n for n, i in enumerate(body)}
        shape = []
        for instruction in body:
            line = text(instruction)
            destination = target_of(instruction)
            if destination is not None:
                line = f'{instruction.mnemonic} #{index.get(destination, "out")}'
            elif self.image.rip_target(instruction) is not None:
                line = re.sub(r'\[rip [^\]]*\]', f'[constant {self.constant(self.image.rip_target(instruction))}]', line)
            shape.append(line)
        return dict(host=hex(span[0]), size=span[1] - span[0], loop=hex(body[0].address), loop_end=hex(leave),
                    calls=sum(i.mnemonic == 'call' for i in listing),
                    shape=hashlib.sha256('\n'.join(shape).encode()).hexdigest()[:16])

    def fixture_fragment(self, copy):
        host = int(copy['host'], 16)
        span = (host, host + copy['size'])
        listing = [i for i in self.image.instructions(*span) if i.mnemonic != 'nop']
        guard = next(n for n, i in enumerate(listing) if i.address == int(copy['loop'], 16))
        entry = listing[guard - len(ENTRY_CONTRACT) + 1:guard + 1]
        lines = [text(i) for i in entry]
        if not re.fullmatch('\n'.join(ENTRY_CONTRACT), '\n'.join(lines)):
            return None
        leave = next(n for n, i in enumerate(listing) if i.address == int(copy['loop_end'], 16))
        closing = re.fullmatch('\n'.join(EXIT_CONTRACT), '\n'.join(text(i) for i in listing[leave:leave + len(EXIT_CONTRACT)]))
        body = [i for i in listing[guard:leave]]
        body_text = [text(i) for i in body]
        zero = re.compile(r'mov rdx, qword ptr \[r15\]')
        if not closing or not all(line in body_text for line in ELEMENT_READS) or \
                sum(bool(zero.fullmatch(line)) for line in body_text) != 2:
            return None
        written = {i.operands[0].reg for i in body if i.operands and i.operands[0].type == REGISTER and
                   i.mnemonic not in ('cmp', 'test')}
        if x86.X86_REG_R13 in written or x86.X86_REG_R15 in written or x86.X86_REG_RSP in written:
            return None
        zero_loads = {self.image.rip_target(i) for i in listing[:guard]
                      if i.mnemonic == 'lea' and i.operands[0].reg == x86.X86_REG_R15 and self.image.rip_target(i)}
        unity = {self.image.rip_target(i) for i in body if self.image.rip_target(i)}
        if len(zero_loads) != 1 or len(unity) != 1:
            return None
        zero_address, unity_address = zero_loads.pop(), unity.pop()
        if self.constant(zero_address) != 0 or self.constant(unity_address) != UNITY:
            return None
        return dict(host=copy['host'], size=copy['size'], entry=hex(entry[0].address), exit=copy['loop_end'],
                    frame=int(closing.group('frame'), 16), zero=hex(zero_address), unity=hex(unity_address),
                    registers='[rsp] = destination, r13 = factors, r15 = &zero',
                    descriptor='each argument points to a descriptor pointer; elements at +0x0, signed count at +0xc, '
                               'read once from the destination')


def discover(image):
    discovery = Discovery(image)
    functions, unity_globals = discovery.functions_naming_unity()
    copies, leaves = [], []
    for span in functions:
        listing, kernels = discovery.kernels(span)
        calls = sum(i.mnemonic == 'call' for i in listing)
        if not calls:
            leaves.append(dict(rva=hex(span[0]), size=span[1] - span[0], scaling_loops=len(kernels)))
        copies += [discovery.describe(span, listing, k) for k in kernels]
    if not copies:
        fail('no scaling loop was found: the search itself no longer fits this build')
    out_of_line = [c for c in copies if not c['calls']]
    shapes = {}
    for copy in copies:
        shapes.setdefault(copy['shape'], []).append(copy['host'])
    ordered = sorted(shapes.items(), key=lambda s: -len(s[1]))
    fragment = None
    for shape, _ in ordered:
        first = next(c for c in copies if c['shape'] == shape)
        fragment = discovery.fixture_fragment(first)
        if fragment:
            fragment['copies_of_this_shape'] = len(shapes[shape])
            break
    return dict(
        status='out of line' if out_of_line else 'inlined into every caller',
        out_of_line=out_of_line, functions_naming_unity=len(functions),
        unity_constants={hex(a): n for a, n in sorted(unity_globals.items())},
        functions_without_a_call=leaves, inlined_copies=len(copies),
        shapes=[dict(shape=s, copies=len(h)) for s, h in ordered], hosts=copies, fixture=fragment)


def fixture(image, fragment, output):
    host, size = int(fragment['host'], 16), fragment['size']
    code = image.read(host, size)
    data = FIXTURE_MAGIC + struct.pack('<QI', host, size) + hashlib.sha256(code).hexdigest().encode()
    data += struct.pack('<QQI', int(fragment['entry'], 16), int(fragment['exit'], 16), fragment['frame'])
    for name in ('zero', 'unity'):
        address = int(fragment[name], 16)
        data += struct.pack('<Qq', address, image.signed_qword(address))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data + code)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--expected-sha256', default=LINUX_4_6_2_SHA256)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--fixture', type=Path)
    args = parser.parse_args()
    try:
        image = ElfImage(args.exe, expected_sha256=args.expected_sha256)
    except ValueError as error:
        fail(str(error))
    evidence = discover(image)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(dict(executable_sha256=image.sha256, game_launched=False,
                                           status='discovery report, not a manifest', resource_scale=evidence),
                                      indent=2) + '\n', encoding='utf-8')
    if args.fixture:
        if not evidence['fixture']:
            fail('no inlined copy has the register contract the fixture enters through')
        fixture(image, evidence['fixture'], args.fixture)
    print(f'resource scaling is {evidence["status"]}: {evidence["inlined_copies"]} copies in {len(evidence["shapes"])} shapes, '
          f'{len(evidence["out_of_line"])} out of line; wrote {args.output}')
    if evidence['out_of_line']:
        fail('this build has an out-of-line copy: review it, the feature may apply')


if __name__ == '__main__':
    main()
