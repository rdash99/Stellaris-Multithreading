from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import mmap
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

import capstone

LINUX_4_6_2_SHA256 = 'b9ff7e827915ac048ed02a2837980c1b04df959a773563e71fbf9c564688efb1'
DEFAULT_BINARY = Path('/run/media/system/G/SteamLibrary/steamapps/common/Stellaris/stellaris')

PT_LOAD = 1
PT_TLS = 7
PF_EXECUTE = 1
SHT_RELA = 4
STT_OBJECT = 1
STT_FUNC = 2
STT_TLS = 6

R_X86_64_64 = 1
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8
R_X86_64_DTPMOD64 = 16
R_X86_64_DTPOFF64 = 17
R_X86_64_TPOFF64 = 18
RELOCATION_TYPE_NAMES = {
    R_X86_64_64: 'R_X86_64_64', R_X86_64_GLOB_DAT: 'R_X86_64_GLOB_DAT', R_X86_64_JUMP_SLOT: 'R_X86_64_JUMP_SLOT',
    R_X86_64_RELATIVE: 'R_X86_64_RELATIVE', R_X86_64_DTPMOD64: 'R_X86_64_DTPMOD64',
    R_X86_64_DTPOFF64: 'R_X86_64_DTPOFF64', R_X86_64_TPOFF64: 'R_X86_64_TPOFF64',
}

DW_EH_PE_OMIT = 0xff
DW_EH_PE_INDIRECT = 0x80
DW_EH_PE_PCREL = 0x10
DW_EH_PE_DATAREL = 0x30
DW_EH_PE_FORMAT_MASK = 0x0f
DW_EH_PE_APPLICATION_MASK = 0x70

TYPEINFO_CLASS_VTABLES = {
    '_ZTVN10__cxxabiv117__class_type_infoE': 'class',
    '_ZTVN10__cxxabiv120__si_class_type_infoE': 'single',
    '_ZTVN10__cxxabiv121__vmi_class_type_infoE': 'multiple',
}
POINTER_TYPEINFO_EXTENTS = {
    '_ZTVN10__cxxabiv119__pointer_type_infoE': 32,
    '_ZTVN10__cxxabiv129__pointer_to_member_type_infoE': 40,
}
TYPEINFO_VTABLE_ADDRESS_POINT = 16
PURE_VIRTUAL_IMPORTS = {'__cxa_pure_virtual', '__cxa_deleted_virtual'}
RIP_LOAD_PATTERN = rb'(?=([\x48\x4c][\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....))'
BRANCH_PATTERN = rb'(?=([\xe8\xe9]....))'


@dataclass(frozen=True)
class Segment:
    kind: int
    flags: int
    offset: int
    address: int
    file_size: int
    memory_size: int

    @property
    def executable(self) -> bool:
        return bool(self.flags & PF_EXECUTE)

    def contains(self, address: int) -> bool:
        return self.address <= address < self.address + self.memory_size


@dataclass(frozen=True)
class Section:
    name: str
    kind: int
    flags: int
    address: int
    offset: int
    size: int
    entry_size: int


@dataclass(frozen=True)
class DynamicSymbol:
    index: int
    name: str
    kind: int
    binding: int
    section_index: int
    value: int
    size: int

    @property
    def imported(self) -> bool:
        return self.section_index == 0


@dataclass(frozen=True)
class SymbolRelocation:
    kind: int
    symbol: str
    addend: int


@dataclass(frozen=True)
class FrameDescription:
    address: int
    start: int
    end: int
    has_lsda: bool


@dataclass
class TypeInfo:
    address: int
    kind: str
    mangled: str
    name_address: int
    bases: list[dict] = field(default_factory=list)
    flags: int = 0
    demangled: str = ''

    @property
    def extent(self) -> int:
        if self.kind == 'class':
            return 16
        if self.kind == 'single':
            return 24
        return 24 + 16 * len(self.bases)


@dataclass
class Vtable:
    address: int
    offset_to_top: int
    typeinfo: int
    slots: list[int | str]

    @property
    def address_point(self) -> int:
        return self.address + 16

    @property
    def primary(self) -> bool:
        return self.offset_to_top == 0


class ElfImage:
    def __init__(self, path: Path, *, expected_sha256: str = LINUX_4_6_2_SHA256):
        if not re.fullmatch(r'[0-9a-fA-F]{64}', expected_sha256):
            raise ValueError('Expected SHA-256 must contain exactly 64 hexadecimal characters')
        self.path = Path(path)
        with self.path.open('rb') as handle:
            self.data = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        if self.sha256 != expected_sha256.lower():
            raise ValueError(f'Executable SHA-256 mismatch: expected {expected_sha256.lower()}, found {self.sha256}. '
                             'No addresses inspected.')
        if self.data[:4] != b'\x7fELF' or self.data[4] != 2 or self.data[5] != 1:
            raise ValueError('Not a little-endian 64-bit ELF file')
        (self.file_type, self.machine, _, self.entry, program_offset, section_offset, _, _,
         program_entry_size, program_count, section_entry_size, section_count,
         section_names_index) = struct.unpack_from('<HHIQQQIHHHHHH', self.data, 16)
        self.segments = [Segment(*self._program_header(program_offset + i * program_entry_size))
                         for i in range(program_count)]
        self.loads = sorted((s for s in self.segments if s.kind == PT_LOAD), key=lambda s: s.address)
        self.load_starts = [s.address for s in self.loads]
        self.sections = self._section_headers(section_offset, section_entry_size, section_count, section_names_index)
        self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.cs.detail = True

    def _program_header(self, at: int) -> tuple[int, int, int, int, int, int]:
        kind, flags, offset, address, _, file_size, memory_size, _ = struct.unpack_from('<IIQQQQQQ', self.data, at)
        return kind, flags, offset, address, file_size, memory_size

    def _section_headers(self, at: int, entry_size: int, count: int, names_index: int) -> dict[str, Section]:
        if not at or not count:
            return {}
        raw = [struct.unpack_from('<IIQQQQIIQQ', self.data, at + i * entry_size) for i in range(count)]
        names_offset = raw[names_index][4]
        sections = {}
        for name_at, kind, flags, address, offset, size, _, _, _, entry in raw:
            name = self._c_string_at_offset(names_offset + name_at)
            sections[name] = Section(name, kind, flags, address, offset, size, entry)
        return sections

    def _c_string_at_offset(self, offset: int) -> str:
        end = self.data.find(b'\0', offset)
        return self.data[offset:end].decode('latin1')

    def segment_of(self, address: int) -> Segment | None:
        i = bisect.bisect_right(self.load_starts, address) - 1
        if i >= 0 and self.loads[i].contains(address):
            return self.loads[i]
        return None

    def offset(self, address: int) -> int:
        segment = self.segment_of(address)
        if segment is None or address >= segment.address + segment.file_size:
            raise ValueError(f'{address:#x} has no file bytes')
        return segment.offset + address - segment.address

    def address_of_offset(self, offset: int) -> int | None:
        for segment in self.loads:
            if segment.offset <= offset < segment.offset + segment.file_size:
                return segment.address + offset - segment.offset
        return None

    def read(self, address: int, size: int) -> bytes:
        segment = self.segment_of(address)
        if segment is None:
            raise ValueError(f'{address:#x} is outside every loadable segment')
        end = min(address + size, segment.address + segment.memory_size)
        backed_end = min(end, segment.address + segment.file_size)
        backed = b''
        if address < backed_end:
            start = segment.offset + address - segment.address
            backed = self.data[start:start + backed_end - address]
        return backed + b'\0' * (end - address - len(backed))

    def qword(self, address: int) -> int:
        return struct.unpack('<Q', self.read(address, 8))[0]

    def signed_qword(self, address: int) -> int:
        return struct.unpack('<q', self.read(address, 8))[0]

    def c_string(self, address: int, limit: int = 4096) -> str:
        raw = self.read(address, limit)
        return raw.split(b'\0', 1)[0].decode('latin1')

    def is_code(self, address: int) -> bool:
        segment = self.segment_of(address)
        return bool(segment and segment.executable)

    @cached_property
    def code_segments(self) -> list[Segment]:
        return [s for s in self.loads if s.executable]

    @cached_property
    def dynamic_symbols(self) -> list[DynamicSymbol]:
        table = self.sections.get('.dynsym')
        names = self.sections.get('.dynstr')
        if table is None or names is None:
            return []
        symbols = []
        for index in range(table.size // 24):
            name_at, info, _, section_index, value, size = struct.unpack_from('<IBBHQQ', self.data,
                                                                               table.offset + index * 24)
            symbols.append(DynamicSymbol(index, self._c_string_at_offset(names.offset + name_at), info & 0xf,
                                         info >> 4, section_index, value, size))
        return symbols

    @cached_property
    def imported_symbols(self) -> dict[str, DynamicSymbol]:
        return {s.name: s for s in self.dynamic_symbols if s.imported and s.name}

    @cached_property
    def needed_libraries(self) -> list[str]:
        dynamic = self.sections.get('.dynamic')
        names = self.sections.get('.dynstr')
        found = []
        for i in range(dynamic.size // 16):
            tag, value = struct.unpack_from('<qQ', self.data, dynamic.offset + i * 16)
            if tag == 0:
                break
            if tag == 1:
                found.append(self._c_string_at_offset(names.offset + value))
        return found

    def _relocation_entries(self, section: Section):
        return struct.iter_unpack('<QQq', self.data[section.offset:section.offset + section.size])

    @cached_property
    def _relocations(self) -> tuple[dict[int, int], dict[int, SymbolRelocation], dict[str, int]]:
        relative: dict[int, int] = {}
        symbolic: dict[int, SymbolRelocation] = {}
        kinds: dict[str, int] = {}
        symbols = self.dynamic_symbols
        for section in self.sections.values():
            if section.kind != SHT_RELA:
                continue
            for where, info, addend in self._relocation_entries(section):
                kind = info & 0xffffffff
                name = RELOCATION_TYPE_NAMES.get(kind, str(kind))
                kinds[name] = kinds.get(name, 0) + 1
                if kind == R_X86_64_RELATIVE:
                    relative[where] = addend
                else:
                    symbolic[where] = SymbolRelocation(kind, symbols[info >> 32].name if info >> 32 else '', addend)
        return relative, symbolic, kinds

    @property
    def relative_relocations(self) -> dict[int, int]:
        return self._relocations[0]

    @property
    def symbol_relocations(self) -> dict[int, SymbolRelocation]:
        return self._relocations[1]

    @property
    def relocation_counts(self) -> dict[str, int]:
        return self._relocations[2]

    def pointer_at(self, address: int) -> int | str | None:
        if address in self.relative_relocations:
            return self.relative_relocations[address]
        relocation = self.symbol_relocations.get(address)
        if relocation is not None and relocation.kind in (R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT):
            return relocation.symbol if relocation.addend == 0 else f'{relocation.symbol}+{relocation.addend:#x}'
        return None

    def has_relocation(self, address: int) -> bool:
        return address in self.relative_relocations or address in self.symbol_relocations

    @cached_property
    def got_slot_symbols(self) -> dict[int, str]:
        return {where: r.symbol for where, r in self.symbol_relocations.items()
                if r.kind in (R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT, R_X86_64_64) and r.symbol and r.addend == 0}

    @cached_property
    def plt_stubs(self) -> dict[int, str]:
        stubs = {}
        slots = self.got_slot_symbols
        for name, stride, first in (('.plt', 16, 16), ('.plt.sec', 16, 0), ('.plt.got', 8, 0)):
            section = self.sections.get(name)
            if section is None:
                continue
            for stub in range(section.address + first, section.address + section.size, stride):
                slot = self._indirect_jump_slot(stub)
                if slot in slots:
                    stubs[stub] = slots[slot]
        return stubs

    def _indirect_jump_slot(self, stub: int) -> int | None:
        cursor = stub
        if self.read(cursor, 4) == b'\xf3\x0f\x1e\xfa':
            cursor += 4
        if self.read(cursor, 1) == b'\xf2':
            cursor += 1
        if self.read(cursor, 2) != b'\xff\x25':
            return None
        return cursor + 6 + struct.unpack('<i', self.read(cursor + 2, 4))[0]

    def import_target(self, address: int) -> str | None:
        return self.plt_stubs.get(address)

    @cached_property
    def frame_descriptions(self) -> list[FrameDescription]:
        header = self.sections['.eh_frame_hdr']
        base = header.address
        version, frame_pointer_encoding, count_encoding, table_encoding = self.read(base, 4)
        if version != 1:
            raise ValueError(f'Unsupported .eh_frame_hdr version {version}')
        cursor = base + 4
        _, cursor = self.decode_pointer(frame_pointer_encoding, cursor, base)
        count, cursor = self.decode_pointer(count_encoding, cursor, base)
        if table_encoding != 0x3b:
            raise ValueError(f'Unsupported .eh_frame_hdr table encoding {table_encoding:#x}')
        table = struct.unpack_from(f'<{2 * count}i', self.read(cursor, 8 * count))
        common_entries: dict[int, tuple[int, bool]] = {}
        descriptions = []
        self.search_table_mismatches = 0
        for i in range(count):
            initial = base + table[2 * i]
            entry = base + table[2 * i + 1]
            description = self._frame_description(entry, common_entries)
            if description.start != initial:
                self.search_table_mismatches += 1
            descriptions.append(description)
        return descriptions

    def _frame_description(self, address: int, common_entries: dict[int, tuple[int, bool]]) -> FrameDescription:
        length = struct.unpack('<I', self.read(address, 4))[0]
        cursor = address + 4
        if length == 0xffffffff:
            cursor += 8
        common_pointer_field = cursor
        common_delta = struct.unpack('<I', self.read(cursor, 4))[0]
        cursor += 4
        common_address = common_pointer_field - common_delta
        if common_address not in common_entries:
            common_entries[common_address] = self._common_information(common_address)
        encoding, (has_augmentation_data, lsda_encoding) = common_entries[common_address]
        start, cursor = self.decode_pointer(encoding, cursor, self.sections['.eh_frame_hdr'].address)
        span, cursor = self.decode_pointer(encoding & DW_EH_PE_FORMAT_MASK, cursor, 0)
        has_lsda = False
        if has_augmentation_data:
            _, cursor = self.uleb128(cursor)
            if lsda_encoding != DW_EH_PE_OMIT:
                raw_lsda, _ = self.decode_pointer(lsda_encoding & DW_EH_PE_FORMAT_MASK, cursor, 0)
                has_lsda = raw_lsda != 0
        return FrameDescription(address, start, start + span, has_lsda)

    def _common_information(self, address: int) -> tuple[int, tuple[bool, int]]:
        length = struct.unpack('<I', self.read(address, 4))[0]
        cursor = address + 4 + (8 if length == 0xffffffff else 0)
        identifier = struct.unpack('<I', self.read(cursor, 4))[0]
        if identifier != 0:
            raise ValueError(f'{address:#x} is not a CIE')
        cursor += 4
        version = self.read(cursor, 1)[0]
        cursor += 1
        augmentation = self.c_string(cursor, 64)
        cursor += len(augmentation) + 1
        if 'eh' in augmentation:
            cursor += 8
        _, cursor = self.uleb128(cursor)
        _, cursor = self.sleb128(cursor)
        if version == 1:
            cursor += 1
        else:
            _, cursor = self.uleb128(cursor)
        pointer_encoding = 0
        lsda_encoding = DW_EH_PE_OMIT
        if augmentation.startswith('z'):
            _, cursor = self.uleb128(cursor)
            for letter in augmentation[1:]:
                if letter == 'R':
                    pointer_encoding = self.read(cursor, 1)[0]
                    cursor += 1
                elif letter == 'L':
                    lsda_encoding = self.read(cursor, 1)[0]
                    cursor += 1
                elif letter == 'P':
                    personality_encoding = self.read(cursor, 1)[0]
                    _, cursor = self.decode_pointer(personality_encoding, cursor + 1, 0)
                elif letter in 'SB':
                    continue
                else:
                    raise ValueError(f'Unknown CIE augmentation {augmentation!r} at {address:#x}')
        return pointer_encoding, (augmentation.startswith('z'), lsda_encoding)

    def uleb128(self, address: int) -> tuple[int, int]:
        value = shift = 0
        while True:
            byte = self.read(address, 1)[0]
            address += 1
            value |= (byte & 0x7f) << shift
            shift += 7
            if not byte & 0x80:
                return value, address

    def sleb128(self, address: int) -> tuple[int, int]:
        value = shift = 0
        while True:
            byte = self.read(address, 1)[0]
            address += 1
            value |= (byte & 0x7f) << shift
            shift += 7
            if not byte & 0x80:
                if byte & 0x40:
                    value -= 1 << shift
                return value, address

    def decode_pointer(self, encoding: int, address: int, data_base: int) -> tuple[int, int]:
        if encoding == DW_EH_PE_OMIT:
            return 0, address
        value_format = encoding & DW_EH_PE_FORMAT_MASK
        fixed = {0x00: '<Q', 0x02: '<H', 0x03: '<I', 0x04: '<Q', 0x0a: '<h', 0x0b: '<i', 0x0c: '<q'}
        if value_format in fixed:
            width = struct.calcsize(fixed[value_format])
            value = struct.unpack(fixed[value_format], self.read(address, width))[0]
            following = address + width
        elif value_format == 0x01:
            value, following = self.uleb128(address)
        elif value_format == 0x09:
            value, following = self.sleb128(address)
        else:
            raise ValueError(f'Unsupported pointer encoding {encoding:#x}')
        application = encoding & DW_EH_PE_APPLICATION_MASK
        if application == DW_EH_PE_PCREL:
            value += address
        elif application == DW_EH_PE_DATAREL:
            value += data_base
        elif application:
            raise ValueError(f'Unsupported pointer application {encoding:#x}')
        if encoding & DW_EH_PE_INDIRECT:
            value = self.qword(value & 0xffffffffffffffff)
        return value & 0xffffffffffffffff, following

    def eh_frame_record_counts(self) -> dict[str, int]:
        section = self.sections['.eh_frame']
        cursor = section.address
        end = section.address + section.size
        counts = {'cie': 0, 'fde': 0, 'terminator': 0}
        while cursor < end:
            length = struct.unpack('<I', self.read(cursor, 4))[0]
            if length == 0:
                counts['terminator'] += 1
                cursor += 4
                continue
            header = 4
            if length == 0xffffffff:
                length = struct.unpack('<Q', self.read(cursor + 4, 8))[0]
                header = 12
            identifier = struct.unpack('<I', self.read(cursor + header, 4))[0]
            counts['cie' if identifier == 0 else 'fde'] += 1
            cursor += header + length
        return counts

    @cached_property
    def functions(self) -> list[tuple[int, int]]:
        return sorted({(d.start, d.end) for d in self.frame_descriptions if d.end > d.start})

    @cached_property
    def starts(self) -> list[int]:
        return [f[0] for f in self.functions]

    def enclosing(self, address: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.starts, address) - 1
        return self.functions[i] if i >= 0 and address < self.functions[i][1] else None

    def instructions(self, start: int, end: int):
        return self.cs.disasm(self.read(start, end - start), start)

    def rip_target(self, instruction) -> int | None:
        for operand in instruction.operands:
            if operand.type == capstone.CS_OP_MEM and operand.mem.base == capstone.x86.X86_REG_RIP:
                return instruction.address + instruction.size + operand.mem.disp
        return None

    def disasm(self, address: int, size: int):
        for instruction in self.instructions(address, address + size):
            annotation = ''
            target = self.rip_target(instruction)
            if target is not None:
                annotation = f' ; -> {target:#x}'
                symbol = self.got_slot_symbols.get(target)
                if symbol:
                    annotation += f' <{symbol}>'
                elif self.segment_of(target):
                    raw = self.read(target, 160).split(b'\0')[0]
                    if len(raw) >= 4 and all(32 <= c < 127 for c in raw):
                        annotation += ' ' + repr(raw.decode())
            if instruction.mnemonic in ('call', 'jmp') and instruction.op_str.startswith('0x'):
                symbol = self.import_target(int(instruction.op_str, 16))
                if symbol:
                    annotation += f' <{symbol}@plt>'
            yield (f'{instruction.address:08x}  {instruction.bytes.hex():24s} {instruction.mnemonic:8s} '
                   f'{instruction.op_str}{annotation}')

    def code_chunks(self):
        for segment in self.code_segments:
            yield segment.address, self.data[segment.offset:segment.offset + segment.file_size]

    def string_table(self, pattern: str | None = None) -> dict[int, str]:
        strings = {}
        expression = re.compile(pattern, re.I) if pattern else None
        for segment in self.loads:
            if segment.executable:
                continue
            raw = self.data[segment.offset:segment.offset + segment.file_size]
            for match in re.finditer(rb'[\x20-\x7e]{4,}', raw):
                text = match.group().decode()
                if len(text) < 2000 and (expression is None or expression.search(text)):
                    strings[segment.address + match.start()] = text
        return strings

    def rip_reference_sites(self, targets) -> dict[int, list[int]]:
        wanted = set(targets)
        found: dict[int, list[int]] = {}
        for base, code in self.code_chunks():
            for match in re.finditer(RIP_LOAD_PATTERN, code, re.S):
                site = base + match.start()
                target = site + 7 + struct.unpack_from('<i', match.group(1), 3)[0]
                if target in wanted:
                    instruction = next(self.cs.disasm(match.group(1), site), None)
                    if instruction is not None and instruction.size == 7:
                        found.setdefault(target, []).append(site)
        return found

    def branch_sites(self, targets) -> dict[int, list[tuple[str, int]]]:
        wanted = set(targets)
        found: dict[int, list[tuple[str, int]]] = {}
        for base, code in self.code_chunks():
            for match in re.finditer(BRANCH_PATTERN, code, re.S):
                site = base + match.start()
                target = site + 5 + struct.unpack_from('<i', match.group(1), 1)[0]
                if target in wanted:
                    kind = 'call' if match.group(1)[0] == 0xe8 else 'jump'
                    found.setdefault(target, []).append((kind, site))
        return found

    def refs(self, pattern: str) -> list[dict]:
        strings = self.string_table(pattern)
        found = []
        for target, sites in sorted(self.rip_reference_sites(strings).items()):
            for site in sites:
                span = self.enclosing(site)
                found.append(dict(string=strings[target], string_address=hex(target), instruction_address=hex(site),
                                  function=[hex(v) for v in span] if span else None))
        return sorted(found, key=lambda r: int(r['instruction_address'], 16))

    def address_refs(self, target: int) -> list[dict]:
        found = []
        for site in self.rip_reference_sites([target]).get(target, []):
            span = self.enclosing(site)
            found.append(dict(kind='rip_candidate', address=hex(site),
                              function=[hex(v) for v in span] if span else None))
        for kind, site in self.branch_sites([target]).get(target, []):
            span = self.enclosing(site)
            found.append(dict(kind=f'{kind}_candidate', address=hex(site),
                              function=[hex(v) for v in span] if span else None))
        for where, value in self.relative_relocations.items():
            if value == target:
                found.append(dict(kind='relative_relocation', address=hex(where)))
        return found

    @cached_property
    def typeinfos(self) -> dict[int, TypeInfo]:
        found: dict[int, TypeInfo] = {}
        for where, relocation in self.symbol_relocations.items():
            kind = TYPEINFO_CLASS_VTABLES.get(relocation.symbol)
            if kind is None or relocation.addend != TYPEINFO_VTABLE_ADDRESS_POINT:
                continue
            name_address = self.relative_relocations.get(where + 8)
            if name_address is None:
                continue
            info = TypeInfo(where, kind, self.c_string(name_address).lstrip('*'), name_address)
            if kind == 'single':
                info.bases.append(dict(base=self.pointer_at(where + 16), offset=0, virtual=False, public=True))
            elif kind == 'multiple':
                flags, count = struct.unpack('<II', self.read(where + 16, 8))
                info.flags = flags
                for i in range(count):
                    offset_flags = self.signed_qword(where + 32 + 16 * i)
                    info.bases.append(dict(base=self.pointer_at(where + 24 + 16 * i), offset=offset_flags >> 8,
                                           virtual=bool(offset_flags & 1), public=bool(offset_flags & 2)))
            found[where] = info
        names = demangle_type_names([t.mangled for t in found.values()])
        for info in found.values():
            info.demangled = names.get(info.mangled, info.mangled)
        return found

    @cached_property
    def _typeinfo_spans(self) -> tuple[list[int], list[int]]:
        ordered = [(t.address, t.address + t.extent) for t in self.typeinfos.values()]
        for where, relocation in self.symbol_relocations.items():
            extent = POINTER_TYPEINFO_EXTENTS.get(relocation.symbol)
            if extent and relocation.addend == TYPEINFO_VTABLE_ADDRESS_POINT:
                ordered.append((where, where + extent))
        ordered.sort()
        return [s for s, _ in ordered], [e for _, e in ordered]

    def inside_typeinfo(self, address: int) -> bool:
        starts, ends = self._typeinfo_spans
        i = bisect.bisect_right(starts, address) - 1
        return i >= 0 and address < ends[i]

    def _virtual_slot(self, address: int) -> int | str | None:
        if address in self.relative_relocations:
            target = self.relative_relocations[address]
            return target if self.is_code(target) else None
        relocation = self.symbol_relocations.get(address)
        if relocation is None or relocation.kind != R_X86_64_64 or relocation.addend:
            return None
        if relocation.symbol.startswith(('_ZTV', '_ZTI', '_ZTS')):
            return None
        symbol = self.imported_symbols.get(relocation.symbol)
        if symbol is not None and symbol.kind in (STT_OBJECT, STT_TLS):
            return None
        return relocation.symbol

    @cached_property
    def vtables(self) -> list[Vtable]:
        known = self.typeinfos
        found = []
        for where, value in self.relative_relocations.items():
            if value not in known or self.inside_typeinfo(where):
                continue
            header = where - 8
            if self.has_relocation(header):
                continue
            offset_to_top = self.signed_qword(header)
            if not -(1 << 31) < offset_to_top <= 0:
                continue
            slots = []
            cursor = where + 8
            while True:
                slot = self._virtual_slot(cursor)
                if slot is None:
                    break
                slots.append(slot)
                cursor += 8
            found.append(Vtable(header, offset_to_top, value, slots))
        return sorted(found, key=lambda v: v.address)

    @cached_property
    def vtables_by_typeinfo(self) -> dict[int, list[Vtable]]:
        grouped: dict[int, list[Vtable]] = {}
        for vtable in self.vtables:
            grouped.setdefault(vtable.typeinfo, []).append(vtable)
        return grouped

    def base_name(self, base: int | str | None) -> str | None:
        if isinstance(base, int):
            info = self.typeinfos.get(base)
            return info.demangled if info else hex(base)
        if isinstance(base, str) and base.startswith('_ZTI'):
            return demangle_type_names([base[4:]]).get(base[4:], base)
        return base

    def classes_named(self, name: str) -> list[TypeInfo]:
        return [t for t in self.typeinfos.values() if t.demangled == name]

    def class_report(self, info: TypeInfo) -> dict:
        vtables = self.vtables_by_typeinfo.get(info.address, [])
        return dict(
            name=info.demangled, mangled=info.mangled, typeinfo=hex(info.address), kind=info.kind,
            bases=[dict(name=self.base_name(b['base']), offset=hex(b['offset']), virtual=b['virtual'],
                        public=b['public']) for b in info.bases],
            vtables=[dict(address=hex(v.address), address_point=hex(v.address_point),
                          offset_to_top=hex(v.offset_to_top), slots=len(v.slots)) for v in vtables])


def demangle_type_names(mangled_names: list[str]) -> dict[str, str]:
    unique = sorted(set(mangled_names))
    tool = shutil.which('c++filt')
    if not unique or tool is None:
        return {}
    completed = subprocess.run([tool], input='\n'.join('_ZTS' + n for n in unique) + '\n', capture_output=True,
                               text=True, check=True)
    prefix = 'typeinfo name for '
    lines = completed.stdout.splitlines()
    return {mangled: line[len(prefix):] for mangled, line in zip(unique, lines) if line.startswith(prefix)}


def main() -> int:
    parser = argparse.ArgumentParser(description='Inspect the native Linux game executable; addresses are offsets '
                                                 'from load base 0.')
    parser.add_argument('--binary', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--expected-sha256', default=LINUX_4_6_2_SHA256)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--summary', action='store_true')
    action.add_argument('--refs', metavar='REGEX')
    action.add_argument('--address-refs', type=lambda v: int(v, 0), metavar='ADDRESS')
    action.add_argument('--disasm', type=lambda v: int(v, 0), metavar='ADDRESS')
    action.add_argument('--enclosing', type=lambda v: int(v, 0), metavar='ADDRESS')
    action.add_argument('--class', dest='class_pattern', metavar='REGEX')
    parser.add_argument('--bytes', type=lambda v: int(v, 0), default=512)
    parser.add_argument('--function', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        image = ElfImage(args.binary, expected_sha256=args.expected_sha256)
    except ValueError as exc:
        parser.exit(2, f'{exc}\n')
    if args.summary:
        result = json.dumps(dict(
            sha256=image.sha256, entry=hex(image.entry), needed=image.needed_libraries,
            segments=[dict(kind=s.kind, flags=s.flags, address=hex(s.address), file_size=hex(s.file_size),
                           memory_size=hex(s.memory_size)) for s in image.segments],
            relocations=image.relocation_counts, frame_descriptions=len(image.frame_descriptions),
            search_table_mismatches=image.search_table_mismatches, functions=len(image.functions),
            plt_stubs=len(image.plt_stubs), typeinfos=len(image.typeinfos), vtables=len(image.vtables)), indent=2)
    elif args.refs:
        result = json.dumps(image.refs(args.refs), indent=2)
    elif args.address_refs is not None:
        result = json.dumps(image.address_refs(args.address_refs), indent=2)
    elif args.enclosing is not None:
        span = image.enclosing(args.enclosing)
        result = json.dumps([hex(v) for v in span] if span else None)
    elif args.class_pattern:
        expression = re.compile(args.class_pattern)
        result = json.dumps([image.class_report(t) for t in sorted(image.typeinfos.values(), key=lambda t: t.address)
                             if expression.search(t.demangled)], indent=2)
    else:
        start, end = args.disasm, args.disasm + args.bytes
        if args.function:
            span = image.enclosing(args.disasm)
            if span is None:
                parser.exit(2, 'No frame description contains this address\n')
            start, end = span
        result = '\n'.join(image.disasm(start, end - start))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(result, encoding='utf-8')
        print(f'Wrote {args.output}')
    else:
        print(result)
    return 0


if __name__ == '__main__':
    sys.exit(main())
