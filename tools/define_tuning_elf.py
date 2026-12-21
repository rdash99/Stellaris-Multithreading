from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_image import DEFAULT_BINARY, ElfImage
from verify_define_tuning import scaled, vanilla_defines

ROOT = Path(__file__).resolve().parents[1]
WINDOWS_POLICY_MANIFEST = ROOT / 'research/builds/4_6_2_acacab22/manifest.json'
TARGET_BUILD_ID = '4_6_2_b9ff7e82'
TARGET_PRIVATE = ROOT / 'research/private' / TARGET_BUILD_ID
LINUX_BUILDS = {
    'b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1': '4.6.2',
    '19b0864e458b725b7fda8e65acbae07a906e1e9784cc09f6ba28fefe07725159': '4.6.1',
    'a34b6c817c70214462180498aef9be0276740b8600c8114229db6e52368e1068': '4.5.4',
    'f5d5a329515ca615b62de80ba35b19b4036ebfa4866a54a11e543a1e15a110d7': '4.4.6',
}
OLDER_LINUX_EXECUTABLES = sorted((ROOT / 'research/private/linux_depots').glob('*/stellaris'))

SYSV_REGISTRATION = re.compile(rb'\x48\x89\xf7\x48\x8d\x35(....)\x48\x8d\x15(....)\x48\x8d\x0d(....)\xe9(....)', re.S)
THUNK_SIZE = 29
KEY_LOAD_AT, GLOBAL_LOAD_AT, READER_JUMP_AT = 10, 17, 24
HELPER_CLASS_PREFIX = 'NDefines::CDefineRegistryHelper_'
HELPER_BASE_CLASS = 'NDefines::CDefineRegistryHelperBase'
READER_SOURCE_SUFFIX = '/clausewitzlib/definesreader.h'
READER_MISSING_FORMAT = 'Could not find define %s in table %s or wrong format'
SCANF_IMPORT = '__isoc99_sscanf'
STRCMP_IMPORT = 'strcmp'
INT32_FORMATS = ('%i', '%d')
FIXED64_FORMAT = '%lli'
FIXED_SCALE = 100000
KIND_WIDTH = dict(int32=4, fixed64=8)
DEFINE_KINDS = ('int32', 'fixed64')
CALLEE_SAVED = {x86.X86_REG_RBX, x86.X86_REG_RBP, x86.X86_REG_R12, x86.X86_REG_R13, x86.X86_REG_R14, x86.X86_REG_R15}
DETOUR_PATCH_BYTES = 14
STAND_IN_BYTES = 14
SEARCH_WINDOW = 0x10000
TRAILING_IMMEDIATE_SIZES = (0, 1, 2, 4)
HELPER_REGISTRATION_WINDOW = 24
BRANCH_GROUPS = (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET, capstone.CS_GRP_INT)


class Unproven(Exception):
    pass


@dataclass(frozen=True)
class Registration:
    thunk: int
    section: str
    key: str
    section_string: int
    key_string: int
    global_rva: int
    reader: int


def require(condition: bool, failure: str) -> None:
    if not condition:
        raise Unproven(failure)


def sha256_of(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def open_linux_executable(path: Path) -> tuple[ElfImage, str]:
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    label = LINUX_BUILDS.get(digest)
    if label is None:
        raise Unproven(f'{path}: sha256 {digest} is not a known Linux Stellaris build')
    try:
        return ElfImage(path, expected_sha256=digest), label
    except ValueError as error:
        raise Unproven(f'{path} ({label}): {error}') from error


def routine_record(image: ElfImage, start: int, size: int) -> dict:
    return dict(rva=hex(start), size=size, sha256=sha256_of(image.read(start, size)))


def printable_c_string(image: ElfImage, address: int) -> str | None:
    if image.segment_of(address) is None or image.is_code(address):
        return None
    raw = image.read(address, 256).split(b'\0', 1)[0]
    return raw.decode('ascii') if raw and all(32 <= c < 127 for c in raw) else None


def registrations(image: ElfImage) -> tuple[list[Registration], list[Registration]]:
    found, unbounded = [], []
    for base, code in image.code_chunks():
        for match in SYSV_REGISTRATION.finditer(code):
            at = base + match.start()
            def target(group: int, end: int) -> int:
                return at + end + struct.unpack('<i', match.group(group))[0]
            section_string, key_string = target(1, KEY_LOAD_AT), target(2, GLOBAL_LOAD_AT)
            section, key = printable_c_string(image, section_string), printable_c_string(image, key_string)
            if section is None or key is None:
                continue
            row = Registration(at, section, key, section_string, key_string, target(3, READER_JUMP_AT),
                               target(4, THUNK_SIZE))
            (found if image.enclosing(at) == (at, at + THUNK_SIZE) else unbounded).append(row)
    return found, unbounded


def exact_string_addresses(image: ElfImage, text: str) -> list[int]:
    needle = text.encode('ascii') + b'\0'
    found = []
    for segment in image.loads:
        if segment.executable:
            continue
        raw = image.data[segment.offset:segment.offset + segment.file_size]
        at = raw.find(needle)
        while at != -1:
            if at == 0 or raw[at - 1] == 0:
                found.append(segment.address + at)
            at = raw.find(needle, at + 1)
    return found


class RipReferences:
    def __init__(self, image: ElfImage):
        self.image = image
        self.chunks = list(image.code_chunks())
        self.decoded: dict[tuple[int, int], list] = {}

    def candidate_functions(self, target: int) -> tuple[set[tuple[int, int]], list[int]]:
        functions, outside = set(), []
        for base, code in self.chunks:
            for start in range(0, len(code) - 3, SEARCH_WINDOW):
                stop = min(start + SEARCH_WINDOW, len(code) - 3)
                for trailing in TRAILING_IMMEDIATE_SIZES:
                    def needed(at: int) -> int:
                        return target - (base + at + 4 + trailing)
                    halves = {(needed(start) & 0xffffffff) >> 16, (needed(stop - 1) & 0xffffffff) >> 16}
                    for half in halves:
                        probe = struct.pack('<H', half)
                        hit = code.find(probe, start + 2, stop + 2)
                        while hit != -1:
                            at = hit - 2
                            if start <= at < stop and struct.unpack_from('<i', code, at)[0] == needed(at):
                                span = self.image.enclosing(base + at)
                                if span is None:
                                    outside.append(base + at)
                                else:
                                    functions.add(span)
                            hit = code.find(probe, hit + 1, stop + 2)
        return functions, outside

    def instructions_of(self, span: tuple[int, int]) -> list:
        if span not in self.decoded:
            self.decoded[span] = list(self.image.instructions(*span))
        return self.decoded[span]

    def instructions_referencing(self, target: int) -> tuple[list, list[int]]:
        functions, outside = self.candidate_functions(target)
        found = [i for span in sorted(functions) for i in self.instructions_of(span) if self.image.rip_target(i) == target]
        return found, outside


def memory_operand(instruction):
    operands = [o for o in instruction.operands if o.type == capstone.CS_OP_MEM]
    return operands[0] if len(operands) == 1 else None


def access_of(instruction) -> str:
    if instruction.mnemonic == 'lea':
        return 'address'
    operand = memory_operand(instruction)
    if operand is None:
        return 'unknown'
    writes, reads = operand.access & capstone.CS_AC_WRITE, operand.access & capstone.CS_AC_READ
    return 'read_write' if writes and reads else 'write' if writes else 'read' if reads else 'unknown'


def is_register_move(instruction, destination: int | None, source: int | None) -> bool:
    if instruction.mnemonic != 'mov' or len(instruction.operands) != 2:
        return False
    first, second = instruction.operands
    return (first.type == capstone.CS_OP_REG and second.type == capstone.CS_OP_REG and
            (destination is None or first.reg == destination) and (source is None or second.reg == source))


def writes_register(instruction, register: int) -> bool:
    _, written = instruction.regs_access()
    return register in written


def direct_target(instruction) -> int | None:
    if instruction.mnemonic in ('call', 'jmp') and len(instruction.operands) == 1 and \
            instruction.operands[0].type == capstone.CS_OP_IMM:
        return instruction.operands[0].imm
    return None


def is_branch(instruction) -> bool:
    return any(instruction.group(g) for g in BRANCH_GROUPS)


def bounded_instructions(image: ElfImage, start: int, what: str) -> list:
    span = image.enclosing(start)
    require(span is not None and span[0] == start, f'{what} {start:#x} is not the start of an FDE-bounded routine')
    instructions = list(image.instructions(*span))
    require(sum(i.size for i in instructions) == span[1] - span[0], f'{what} {start:#x} does not decode to its end')
    return instructions


def entry_copy(instructions, argument: int, what: str) -> int:
    for instruction in instructions:
        if is_register_move(instruction, None, argument) and instruction.operands[0].reg in CALLEE_SAVED:
            return instruction.operands[0].reg
        require(not writes_register(instruction, argument),
                f'{what}: argument register is overwritten at {instruction.address:#x} before it is saved')
    raise Unproven(f'{what}: argument register is never saved')


def held_until(instructions, register: int, first: int, last: int) -> bool:
    return not any(writes_register(i, register) for i in instructions if first < i.address < last)


def call_passing(instructions, register_argument: int, held: int) -> list:
    found = []
    for index, instruction in enumerate(instructions):
        if direct_target(instruction) is None or instruction.mnemonic != 'call' or index == 0:
            continue
        if any(is_register_move(previous, register_argument, held) for previous in instructions[max(0, index - 3):index]) and \
                not any(writes_register(i, register_argument) and not is_register_move(i, register_argument, held)
                        for i in instructions[max(0, index - 3):index]):
            found.append(instruction)
    return found


def string_operands(image: ElfImage, instructions) -> set[str]:
    texts = set()
    for instruction in instructions:
        target = image.rip_target(instruction)
        if target is not None and instruction.mnemonic == 'lea':
            text = printable_c_string(image, target)
            if text is not None:
                texts.add(text)
    return texts


def format_before(image: ElfImage, instructions, call) -> str | None:
    for instruction in reversed([i for i in instructions if i.address < call.address]):
        if writes_register(instruction, x86.X86_REG_RSI):
            target = image.rip_target(instruction)
            return printable_c_string(image, target) if instruction.mnemonic == 'lea' and target is not None else None
    return None


def classify_converter(image: ElfImage, converter: int) -> tuple[str, dict]:
    what = f'value converter {converter:#x}'
    instructions = bounded_instructions(image, converter, what)
    scanf_calls = [i for i in instructions if direct_target(i) is not None and i.mnemonic == 'call' and
                   image.import_target(direct_target(i)) == SCANF_IMPORT]
    require(scanf_calls, f'{what} does not call {SCANF_IMPORT}')
    formats = [format_before(image, instructions, call) for call in scanf_calls]
    if len(scanf_calls) == 1 and formats[0] in INT32_FORMATS:
        call = scanf_calls[0]
        destination_moves = [i for i in instructions if i.address < call.address and
                             is_register_move(i, x86.X86_REG_RDX, x86.X86_REG_RSI)]
        require(len(destination_moves) == 1, f'{what}: the scanf destination is not the caller\'s destination')
        move = destination_moves[0]
        require(held_until(instructions, x86.X86_REG_RSI, converter - 1, move.address) and
                held_until(instructions, x86.X86_REG_RDX, move.address, call.address),
                f'{what}: the destination register is overwritten before scanf')
        stores = [i for i in instructions if access_of(i) in ('write', 'read_write')]
        require(not stores, f'{what}: an int32 converter stores to memory itself at {[hex(i.address) for i in stores]}')
        return 'int32', dict(converter=routine_record(image, converter, sum(i.size for i in instructions)),
                             scanf_format=formats[0], destination='scanf int* argument (4 bytes)')
    require(all(f == FIXED64_FORMAT for f in formats),
            f'{what}: scanf formats {formats} are neither one int32 format nor all {FIXED64_FORMAT}')
    holder = entry_copy(instructions, x86.X86_REG_RSI, what)
    scales = [i for i in instructions if i.mnemonic == 'imul' and
              any(o.type == capstone.CS_OP_IMM and o.imm == FIXED_SCALE for o in i.operands)]
    require(scales, f'{what}: no multiplication by {FIXED_SCALE}')
    stores = [i for i in instructions if access_of(i) == 'write' and memory_operand(i).mem.base == holder]
    require(stores and all(memory_operand(i).size == 8 and memory_operand(i).mem.disp == 0 and
                           memory_operand(i).mem.index == 0 for i in stores),
            f'{what}: stores through the destination are not all whole qwords')
    require(sum(1 for i in instructions if writes_register(i, holder) and i.mnemonic != 'pop') == 1,
            f'{what}: the destination register is reassigned')
    return 'fixed64', dict(converter=routine_record(image, converter, sum(i.size for i in instructions)),
                           scanf_format=FIXED64_FORMAT, scale=FIXED_SCALE,
                           destination_stores=[hex(i.address) for i in stores])


def prove_reader(image: ElfImage, reader: int, thunks: list[Registration]) -> tuple[str, dict]:
    what = f'define reader {reader:#x}'
    instructions = bounded_instructions(image, reader, what)
    size = sum(i.size for i in instructions)
    texts = string_operands(image, instructions)
    require(any(t.endswith(READER_SOURCE_SUFFIX) for t in texts) and READER_MISSING_FORMAT in texts,
            f'{what} does not name definesreader.h and "{READER_MISSING_FORMAT}"')
    state = entry_copy(instructions, x86.X86_REG_RDI, what)
    section = entry_copy(instructions, x86.X86_REG_RSI, what)
    key = entry_copy(instructions, x86.X86_REG_RDX, what)
    destination = entry_copy(instructions, x86.X86_REG_RCX, what)
    require(len({state, section, key, destination}) == 4, f'{what}: arguments share a saved register')
    for held in (state, section, key, destination):
        require(sum(1 for i in instructions if writes_register(i, held) and i.mnemonic != 'pop') == 1,
                f'{what}: a saved argument is reassigned')
    section_compares = [c for c in call_passing(instructions, x86.X86_REG_RSI, section)
                        if image.import_target(direct_target(c)) == STRCMP_IMPORT]
    lookups = call_passing(instructions, x86.X86_REG_RSI, key)
    converters = call_passing(instructions, x86.X86_REG_RSI, destination)
    require(len(section_compares) == 1, f'{what}: the section is not compared exactly once with strcmp')
    require(len(lookups) == 1 and image.import_target(direct_target(lookups[0])) is None,
            f'{what}: the key is not passed to exactly one engine lookup')
    require(len(converters) == 1 and image.import_target(direct_target(converters[0])) is None,
            f'{what}: the destination is not passed to exactly one engine converter')
    kind, conversion = classify_converter(image, direct_target(converters[0]))
    reach = image.branch_sites([reader]).get(reader, [])
    expected_jumps = sorted(t.thunk + READER_JUMP_AT for t in thunks if t.reader == reader)
    require(sorted(site for _, site in reach) == expected_jumps and all(kind_ == 'jump' for kind_, _ in reach),
            f'{what} is reached by direct branches other than its registration thunks')
    require(not any(v == reader for v in image.relative_relocations.values()),
            f'{what} is also reached through a data pointer')
    require(not image.rip_reference_sites([reader]), f'{what} has its address taken in code')
    patched, covered = [], 0
    for instruction in instructions:
        if covered >= DETOUR_PATCH_BYTES:
            break
        require(image.rip_target(instruction) is None and not is_branch(instruction),
                f'{what}: the detour window holds a RIP-relative or branch instruction at {instruction.address:#x}')
        patched.append(instruction)
        covered += instruction.size
    inward = [i for i in instructions if direct_target(i) is not None and reader < direct_target(i) < reader + covered]
    inward += [i for i in instructions if i.group(capstone.CS_GRP_JUMP) and i.operands and
               i.operands[0].type == capstone.CS_OP_IMM and reader < i.operands[0].imm < reader + covered]
    require(not inward, f'{what}: a branch lands inside the detour window')
    return kind, dict(routine=routine_record(image, reader, size), kind=kind, conversion=conversion,
                      lookup=hex(direct_target(lookups[0])), section_compare=hex(section_compares[0].address),
                      registration_jumps=len(expected_jumps), detour_window=covered,
                      detour_window_instructions=[f'{i.mnemonic} {i.op_str}' for i in patched])


def prove_helper(image: ElfImage, row: Registration, references: RipReferences,
                 init_functions: set[int]) -> dict:
    what = f'{row.section}.{row.key} thunk {row.thunk:#x}'
    holders = [v for v in image.vtables if row.thunk in v.slots]
    require(len(holders) == 1 and holders[0].slots == [row.thunk] and holders[0].primary,
            f'{what}: not the only slot of exactly one primary vtable')
    vtable = holders[0]
    info = image.typeinfos.get(vtable.typeinfo)
    expected_class = HELPER_CLASS_PREFIX + row.section + row.key
    require(info is not None and info.demangled == expected_class,
            f'{what}: vtable class is {info.demangled if info else None}, not {expected_class}')
    bases = [image.base_name(b['base']) for b in info.bases]
    require(bases == [HELPER_BASE_CLASS], f'{what}: helper class bases are {bases}')
    sites = image.rip_reference_sites([vtable.address_point]).get(vtable.address_point, [])
    require(len(sites) == 1, f'{what}: the helper vtable is loaded at {len(sites)} code sites, not one')
    span = image.enclosing(sites[0])
    require(span is not None and span[0] in init_functions,
            f'{what}: the helper vtable is not installed by a static initializer listed in .init_array')
    instructions = references.instructions_of(span)
    index = next((n for n, i in enumerate(instructions) if i.address == sites[0]), None)
    require(index is not None, f'{what}: the vtable load is not on an instruction boundary')
    window = instructions[index:index + HELPER_REGISTRATION_WINDOW]
    install = window[1] if len(window) > 1 else None
    require(install is not None and access_of(install) == 'write' and memory_operand(install).size == 8 and
            window[0].mnemonic == 'lea' and install.operands[1].type == capstone.CS_OP_REG and install.operands[1].reg == window[0].operands[0].reg,
            f'{what}: the vtable load is not followed by its store into the helper object')
    helper = image.rip_target(install)
    require(helper is not None, f'{what}: the helper object is not a static object')
    address_loads = [n for n, i in enumerate(window) if i.mnemonic == 'lea' and image.rip_target(i) == helper]
    require(address_loads, f'{what}: the helper object\'s address is not taken after its vtable is installed')
    call = next((i for i in window[address_loads[0]:] if i.mnemonic == 'call'), None)
    require(call is not None and direct_target(call) is not None, f'{what}: the helper is not passed to a registration call')
    registry_loads = [i for i in window[address_loads[0]:] if i.address < call.address and i.mnemonic == 'lea' and
                      i.operands[0].reg == x86.X86_REG_RDI]
    require(len(registry_loads) == 1, f'{what}: the registration call names no single registry')
    return dict(helper_class=expected_class, vtable=hex(vtable.address), helper_object=hex(helper),
                static_initializer=hex(span[0]), registry_insert=hex(direct_target(call)),
                registry=hex(image.rip_target(registry_loads[0])), registration_call=hex(call.address))


def first_use_through(references: RipReferences, load, what: str) -> int:
    register = load.operands[0].reg
    instructions = references.instructions_of(references.image.enclosing(load.address))
    after = [i for i in instructions if i.address > load.address]
    for instruction in after:
        operand = memory_operand(instruction)
        uses_as_base = operand is not None and operand.mem.base == register
        read, written = instruction.regs_access()
        if uses_as_base:
            require(operand.mem.index == 0 and operand.mem.disp == 0 and access_of(instruction) == 'read' and
                    all(o.access == capstone.CS_AC_WRITE for o in instruction.operands
                        if o.type == capstone.CS_OP_REG and o.reg == register),
                    f'{what}: its address loaded at {load.address:#x} is used by {instruction.mnemonic} '
                    f'{instruction.op_str} at {instruction.address:#x}')
            return operand.size
        require(register not in read and register not in written and not is_branch(instruction),
                f'{what}: its address loaded at {load.address:#x} reaches {instruction.mnemonic} '
                f'{instruction.op_str} at {instruction.address:#x} before it is dereferenced')
    raise Unproven(f'{what}: its address loaded at {load.address:#x} is never dereferenced')


def section_name(image: ElfImage, address: int) -> str | None:
    for name, section in image.sections.items():
        if section.address and section.address <= address < section.address + section.size:
            return name
    return None


def prove_global(image: ElfImage, row: Registration, kind: str, references: RipReferences,
                 all_rows: list[Registration]) -> dict:
    what = f'{row.section}.{row.key} global {row.global_rva:#x}'
    width = KIND_WIDTH[kind]
    require(row.global_rva % width == 0, f'{what} is not aligned for {kind}')
    require(sum(1 for r in all_rows if r.global_rva == row.global_rva) == 1, f'{what} is registered more than once')
    require(not any(r.global_rva != row.global_rva and row.global_rva < r.global_rva + 4 and
                    r.global_rva < row.global_rva + width for r in all_rows),
            f'{what} overlaps another registered define')
    section = section_name(image, row.global_rva)
    require(section in ('.bss', '.data'), f'{what} lies in {section}, not in .bss or .data')
    require(not any(image.has_relocation(row.global_rva + n) for n in range(width)), f'{what} has a load-time relocation')
    segment = image.segment_of(row.global_rva)
    file_backed = row.global_rva + width <= segment.address + segment.file_size
    initial = int.from_bytes(image.read(row.global_rva, width), 'little', signed=True)
    found, outside = references.instructions_referencing(row.global_rva)
    require(not outside, f'{what} has candidate references outside every FDE: {[hex(a) for a in outside]}')
    accesses = [(i.address, access_of(i), (memory_operand(i).size if memory_operand(i) else 0)) for i in found]
    require(sum(1 for a, access, _ in accesses if a == row.thunk + GLOBAL_LOAD_AT and access == 'address') == 1,
            f'{what}: the thunk does not load its address')
    writes = [a for a, access, _ in accesses if access in ('write', 'read_write', 'unknown')]
    require(not writes, f'{what} is written or used opaquely by code at {[hex(a) for a in writes]}')
    reads = [(a, size) for a, access, size in accesses if access == 'read']
    indirect = [i for i in found if access_of(i) == 'address' and i.address != row.thunk + GLOBAL_LOAD_AT]
    for instruction in indirect:
        reads.append((instruction.address, first_use_through(references, instruction, what)))
    require(all(size == width for _, size in reads),
            f'{what}: read with widths {sorted({s for _, s in reads})}, not {width}')
    interior = []
    for offset in range(1, width):
        inside, inside_outside = references.instructions_referencing(row.global_rva + offset)
        interior += [i.address for i in inside] + inside_outside
    require(not interior, f'{what}: code addresses its interior at {[hex(a) for a in interior]}')
    return dict(section=section, initial_value=initial, file_backed=file_backed, engine_reads=len(reads),
                engine_read_sites=[hex(a) for a, _ in reads],
                reads_through_loaded_address=[hex(i.address) for i in indirect],
                address_taken_by=hex(row.thunk + GLOBAL_LOAD_AT), rip_relative_writers='none')


def defines_files(defines_dir: Path) -> list[Path]:
    return sorted(p for p in defines_dir.glob('*.txt') if p.is_file())


def prove_vanilla(defines_dir: Path | None, section: str, key: str, kind: str) -> dict:
    require(defines_dir is not None and defines_dir.is_dir(), 'no common/defines folder beside the executable')
    holders = []
    for path in defines_files(defines_dir):
        values = vanilla_defines(path.read_text(encoding='utf-8-sig'))
        if (section, key) in values:
            holders.append((path, values[(section, key)]))
    require(len(holders) == 1, f'{section}.{key} is set in {len(holders)} vanilla defines files')
    path, text = holders[0]
    try:
        value = scaled(text, kind)
    except ValueError as error:
        raise Unproven(f'{section}.{key} = {text} does not fit {kind}: {error}') from error
    return dict(file=path.name, text=text, value=value)


def windows_policy() -> list[dict]:
    manifest = json.loads(WINDOWS_POLICY_MANIFEST.read_text(encoding='utf-8'))
    return manifest['defines']['values']


def string_uniqueness(image: ElfImage, row: Registration, all_rows) -> dict:
    addresses = exact_string_addresses(image, row.key)
    require(addresses == [row.key_string], f'{row.key}: the name string is stored at {[hex(a) for a in addresses]}')
    sites = image.rip_reference_sites([row.key_string]).get(row.key_string, [])
    require(sites == [row.thunk + KEY_LOAD_AT],
            f'{row.key}: the name is loaded by code other than its thunk at {[hex(s) for s in sites]}')
    pointers = [w for w, v in image.relative_relocations.items() if v == row.key_string]
    require(not pointers, f'{row.key}: the name is also stored as a data pointer at {[hex(p) for p in pointers]}')
    require(sum(1 for r in all_rows if r.key == row.key) == 1, f'{row.key}: more than one registration thunk names it')
    return dict(name_string=hex(row.key_string), section_string=hex(row.section_string))


def init_array_functions(image: ElfImage) -> set[int]:
    section = image.sections['.init_array']
    return {image.relative_relocations[a] for a in range(section.address, section.address + section.size, 8)
            if a in image.relative_relocations}


def thunk_facts(image: ElfImage, row: Registration, references: RipReferences, rows, init_functions) -> dict:
    facts = dict(thunk=routine_record(image, row.thunk, THUNK_SIZE), section=row.section, reader=hex(row.reader))
    facts.update(string_uniqueness(image, row, rows))
    direct = image.branch_sites([row.thunk]).get(row.thunk, [])
    require(not direct, f'{row.key}: the thunk is also branched to directly from {[hex(s) for _, s in direct]}')
    facts['helper'] = prove_helper(image, row, references, init_functions)
    return facts


def discover(image: ElfImage, defines_dir: Path | None) -> tuple[dict, dict, list[Registration]]:
    rows, unbounded = registrations(image)
    references = RipReferences(image)
    init_functions = init_array_functions(image)
    policy = windows_policy()
    by_key = {}
    for wanted in policy:
        matches = [r for r in rows if r.key == wanted['name']]
        near_misses = [hex(r.thunk) for r in unbounded if r.key == wanted['name']]
        require(not near_misses, f'{wanted["name"]}: registration bytes outside an exact 29-byte routine at {near_misses}')
        require(len(matches) == 1, f'{wanted["name"]}: {len(matches)} registration thunks, not one')
        require(matches[0].section == wanted['section'],
                f'{wanted["name"]}: registered in {matches[0].section}, Windows registers it in {wanted["section"]}')
        by_key[wanted['name']] = matches[0]
    readers, reader_evidence = {}, {}
    for reader in sorted({r.reader for r in by_key.values()}):
        kind, evidence = prove_reader(image, reader, rows)
        require(kind not in readers, f'two readers prove to be {kind}: {readers.get(kind, 0):#x} and {reader:#x}')
        readers[kind] = reader
        reader_evidence[kind] = evidence
    require(set(readers) == set(DEFINE_KINDS), f'the tuned defines use readers of kinds {sorted(readers)}, not both kinds')
    values, value_evidence = [], {}
    for wanted in policy:
        row = by_key[wanted['name']]
        kind = next(k for k, r in readers.items() if r == row.reader)
        require(kind == wanted['kind'], f'{row.key}: Linux reader proves {kind}, Windows kind is {wanted["kind"]}')
        facts = thunk_facts(image, row, references, rows, init_functions)
        facts['global'] = prove_global(image, row, kind, references, rows)
        require(facts['global']['initial_value'] == 0 and not facts['global']['file_backed'],
                f'{row.key}: the global has a static value {facts["global"]["initial_value"]}, expected zero-filled .bss')
        vanilla = prove_vanilla(defines_dir, row.section, row.key, kind)
        require(vanilla['value'] == wanted['vanilla'],
                f'{row.key}: vanilla is {vanilla["value"]} on Linux, {wanted["vanilla"]} on Windows')
        facts['vanilla'] = vanilla
        value_evidence[row.key] = facts
        values.append(dict(name=row.key, section=row.section, thunk=facts['thunk'], global_rva=hex(row.global_rva),
                           kind=kind, vanilla=vanilla['value'], tuned=wanted['tuned']))
    section = dict(readers={k: reader_evidence[k]['routine'] for k in DEFINE_KINDS}, values=values)
    evidence = dict(executable=image.sha256, registrations=len(rows), unbounded_registration_shapes=len(unbounded),
                    readers=reader_evidence, values=value_evidence,
                    registry_inserts=sorted({v['helper']['registry_insert'] for v in value_evidence.values()}),
                    game_launched=False)
    require(len(evidence['registry_inserts']) == 1, 'the tuned defines are registered through different routines')
    return section, evidence, rows


def defines_map(rows: list[Registration]) -> list[dict]:
    return [dict(thunk=hex(r.thunk), category=r.section, name=r.key, address=hex(r.global_rva), handler=hex(r.reader))
            for r in sorted(rows, key=lambda r: r.thunk)]


def fixture_lines(image: ElfImage, build_id: str, section: dict, evidence: dict) -> list[str]:
    image_end = max(s.address + s.memory_size for s in image.loads)
    lines = ['smt-define-tuning-fixture 1', f'build {build_id} {image_end}']
    for kind in DEFINE_KINDS:
        r = section['readers'][kind]
        lines.append(f'reader {kind} {r["rva"]} {r["size"]} {r["sha256"]}')
    for value in section['values']:
        t = value['thunk']
        text = evidence['values'][value['name']]['vanilla']['text']
        lines.append(f'define {value["name"]} {value["section"]} {t["rva"]} {t["size"]} {t["sha256"]} '
                     f'{value["global_rva"]} {value["kind"]} {value["vanilla"]} {value["tuned"]} {text}')
    routines = {f'thunk:{v["name"]}': v['thunk'] for v in section['values']}
    for kind in DEFINE_KINDS:
        routines[f'reader:{kind}'] = section['readers'][kind]
        routines[f'converter:{kind}'] = evidence['readers'][kind]['conversion']['converter']
    lookups = {evidence['readers'][k]['lookup'] for k in DEFINE_KINDS}
    require(len(lookups) == 1, f'the two readers use different lookups {sorted(lookups)}')
    lookup = int(lookups.pop(), 16)
    lookup_span = image.enclosing(lookup)
    require(lookup_span is not None and lookup_span[0] == lookup, 'the define lookup is not an FDE-bounded routine')
    routines['lookup'] = routine_record(image, lookup, lookup_span[1] - lookup_span[0])
    spans = []
    for role, record in routines.items():
        start, size = int(record['rva'], 16), record['size']
        raw = image.read(start, size)
        require(sha256_of(raw) == record['sha256'], f'{role}: bytes changed while writing the fixture')
        spans.append((start, start + size))
        lines.append(f'routine {role} {record["rva"]} {size} {record["sha256"]} {raw.hex()}')
    stand_ins, strings = {}, {}
    for role, record in routines.items():
        start, size = int(record['rva'], 16), record['size']
        for instruction in image.instructions(start, start + size):
            loaded = image.rip_target(instruction)
            if loaded is not None and instruction.mnemonic == 'lea' and not image.is_code(loaded):
                text = printable_c_string(image, loaded)
                if text is not None:
                    strings[loaded] = text.encode('ascii') + b'\0'
            target = direct_target(instruction)
            if target is None or start <= target < start + size or any(a == target for a, _ in spans):
                continue
            stand_ins[target] = image.import_target(target) or 'engine'
    for target, symbol in sorted(stand_ins.items()):
        require(not any(a < target + STAND_IN_BYTES and target < b for a, b in spans),
                f'stand-in at {target:#x} would overwrite a fixture routine')
        lines.append(f'standin {symbol} {target:#x}')
    for address, raw in sorted(strings.items()):
        require(not any(a < address + len(raw) and address < b for a, b in spans), f'string at {address:#x} overlaps code')
        lines.append(f'data {address:#x} {raw.hex()}')
    require(not any(a < d and c < b for (a, b) in spans for (c, d) in spans if (a, b) != (c, d)),
            'fixture routines overlap')
    return lines


def survey(path: Path) -> dict:
    try:
        image, label = open_linux_executable(path)
    except Unproven as error:
        return dict(executable=str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
                    readable=False, failure=str(error))
    rows, unbounded = registrations(image)
    references = RipReferences(image)
    init_functions = init_array_functions(image)
    report = dict(executable=str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path), label=label,
                  sha256=image.sha256, readable=True, registrations=len(rows), unbounded_registration_shapes=len(unbounded),
                  defines={}, readers={})
    reader_kinds = {}
    for wanted in windows_policy():
        facts = {}
        matches = [r for r in rows if r.key == wanted['name']]
        facts['thunks'] = [hex(r.thunk) for r in matches]
        if len(matches) != 1:
            facts['failure'] = f'{len(matches)} registration thunks'
            report['defines'][wanted['name']] = facts
            continue
        row = matches[0]
        facts.update(section=row.section, section_matches_windows=row.section == wanted['section'],
                     global_rva=hex(row.global_rva), reader=hex(row.reader))
        for fact, prove in (('thunk_facts', lambda: thunk_facts(image, row, references, rows, init_functions)),
                            ('reader', lambda: prove_reader(image, row.reader, rows))):
            try:
                facts[fact] = prove()
            except Unproven as error:
                facts[fact] = f'FAILS: {error}'
        if isinstance(facts['reader'], tuple):
            kind, reader_facts = facts['reader']
            facts['reader'] = dict(kind=kind, rva=reader_facts['routine']['rva'], sha256=reader_facts['routine']['sha256'])
            reader_kinds[row.reader] = kind
            report['readers'][kind] = reader_facts['routine']
            facts['kind_matches_windows'] = kind == wanted['kind']
            try:
                facts['global'] = prove_global(image, row, kind, references, rows)
            except Unproven as error:
                facts['global'] = f'FAILS: {error}'
        try:
            facts['vanilla'] = prove_vanilla(path.parent / 'common' / 'defines', row.section, row.key,
                                             reader_kinds.get(row.reader, wanted['kind']))
        except Unproven as error:
            facts['vanilla'] = f'UNPROVEN: {error}'
        report['defines'][wanted['name']] = facts
    return report


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1) + '\n', encoding='utf-8', newline='\n')


def main() -> int:
    parser = argparse.ArgumentParser(description='Discover and prove the define_tuning facts of a native Linux build.')
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--build-id', default=TARGET_BUILD_ID)
    parser.add_argument('--defines-dir', type=Path)
    parser.add_argument('--output', type=Path, default=TARGET_PRIVATE)
    parser.add_argument('--survey', nargs='*', type=Path,
                        help='older Linux executables to report on, fact by fact (default: research/private/linux_depots)')
    args = parser.parse_args()
    if args.survey is not None:
        paths = args.survey or [args.exe, *OLDER_LINUX_EXECUTABLES]
        reports = [survey(p) for p in paths]
        write_json(args.output / 'define_tuning_elf_survey.json', reports)
        print(json.dumps(reports, indent=1))
        print('game was not launched')
        return 0
    try:
        image, label = open_linux_executable(args.exe)
        require(args.build_id.endswith('_' + image.sha256[:8]), f'{args.build_id} does not name this executable')
        defines_dir = args.defines_dir or args.exe.parent / 'common' / 'defines'
        section, evidence, rows = discover(image, defines_dir)
        lines = fixture_lines(image, args.build_id, section, evidence)
    except Unproven as error:
        raise SystemExit(f'define_tuning: not proven: {error}') from error
    evidence.update(build_id=args.build_id, label=label)
    write_json(args.output / 'defines.section.json', section)
    write_json(args.output / 'define_tuning_elf.json', evidence)
    write_json(args.output / 'defines_map.json', defines_map(rows))
    (args.output / 'define_tuning_linux.fixture').write_text('\n'.join(lines) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps(section, indent=1))
    print(f'{len(rows)} registrations; three defines proven; game was not launched')
    return 0


if __name__ == '__main__':
    sys.exit(main())
