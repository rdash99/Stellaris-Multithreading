from __future__ import annotations

import argparse
import json
import mmap
import multiprocessing
import os
import re
import statistics
import sys
import time
from array import array
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import capstone

from elf_image import DEFAULT_BINARY, LINUX_4_6_2_SHA256, ElfImage, TypeInfo

REPOSITORY = Path(__file__).resolve().parent.parent
WINDOWS_BUILD = REPOSITORY / 'research' / 'builds' / '4_6_2_acacab22'
REQUIRED_CLASSES = ('CCountry', 'CFleet', 'CShip', 'CPlanet', 'CGameState', 'CCountryAI', 'CPop', 'CPopGroup',
                    'CSystem', 'CMegastructure', 'CGalacticObject')
WINDOWS_SIZE_MANIFEST_PATHS = {
    'CCountry': ('country_write_watch', 'country_size'),
    'CScope': ('pulse_spread', 'scope_size'),
}
ALLOCATION_IMPORTS = {'_Znwm', '_Znam', '_ZnwmSt11align_val_t', '_ZnwmRKSt9nothrow_t', '_ZnamRKSt9nothrow_t'}
COMPARISON_IMPORTS = ('memcmp', 'bcmp', 'strcmp', 'strncmp', 'strcasecmp', 'strncasecmp', 'wcscmp', 'wmemcmp')
CALLER_SAVED = ('rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11')
GENERAL_REGISTERS = {
    'rax': ('eax', 'ax', 'al', 'ah'), 'rbx': ('ebx', 'bx', 'bl', 'bh'), 'rcx': ('ecx', 'cx', 'cl', 'ch'),
    'rdx': ('edx', 'dx', 'dl', 'dh'), 'rsi': ('esi', 'si', 'sil'), 'rdi': ('edi', 'di', 'dil'),
    'rbp': ('ebp', 'bp', 'bpl'), 'rsp': ('esp', 'sp', 'spl'),
    **{f'r{n}': (f'r{n}d', f'r{n}w', f'r{n}b') for n in range(8, 16)},
}
FULL_REGISTER = {alias: full for full, aliases in GENERAL_REGISTERS.items() for alias in (full, *aliases)}
FORWARD_WINDOW = 300
RIP_OPERAND = re.compile(r'\[rip ([+-]) (0x[0-9a-f]+)\]')
FS_OPERAND = re.compile(r'fs:\[([^\]]*)\]')

_SWEEP: dict = {}


def _sweep_init(path: str, code_segments: list[tuple[int, int, int]], plt: dict[int, str],
                got: dict[int, str]) -> None:
    handle = open(path, 'rb')
    _SWEEP['data'] = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    _SWEEP['segments'] = code_segments
    _SWEEP['plt'] = plt
    _SWEEP['got'] = got


def _file_offset(address: int) -> int:
    for start, size, offset in _SWEEP['segments']:
        if start <= address < start + size:
            return offset + address - start
    raise ValueError(f'{address:#x} is not code')


def tls_category(inner: str) -> str:
    if inner == '0':
        return 'thread_pointer_load'
    if inner == '0x28':
        return 'stack_protector'
    if re.fullmatch(r'0x[0-9a-f]+', inner):
        return 'immediate_offset'
    return 'register_offset'


def _sweep_chunk(functions: list[tuple[int, int]]) -> dict:
    data = _SWEEP['data']
    plt = _SWEEP['plt']
    got = _SWEEP['got']
    disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = decoded = truncated = 0
    import_calls: Counter = Counter()
    import_jumps: Counter = Counter()
    indirect_import_calls: Counter = Counter()
    tls: Counter = Counter()
    tls_examples: dict[str, list[int]] = {}
    call_sites = array('Q')
    call_targets = array('Q')
    for start, end in functions:
        offset = _file_offset(start)
        last = start
        for address, size, mnemonic, operands in disassembler.disasm_lite(data[offset:offset + end - start], start):
            instructions += 1
            last = address + size
            if 'fs:' in operands:
                match = FS_OPERAND.search(operands)
                category = tls_category(match.group(1).strip()) if match else 'other'
                tls[category] += 1
                examples = tls_examples.setdefault(category, [])
                if len(examples) < 5:
                    examples.append(address)
            if mnemonic not in ('call', 'jmp'):
                continue
            if operands.startswith('0x'):
                target = int(operands, 16)
                name = plt.get(target)
                if name is not None:
                    (import_calls if mnemonic == 'call' else import_jumps)[name] += 1
                elif mnemonic == 'call':
                    call_sites.append(address)
                    call_targets.append(target)
            elif mnemonic == 'call' and 'rip' in operands:
                match = RIP_OPERAND.search(operands)
                if match:
                    displacement = int(match.group(2), 16) * (1 if match.group(1) == '+' else -1)
                    name = got.get(address + size + displacement)
                    if name is not None:
                        indirect_import_calls[name] += 1
        decoded += last - start
        if last < end:
            truncated += 1
    return dict(instructions=instructions, decoded=decoded, truncated=truncated, import_calls=import_calls,
                import_jumps=import_jumps, indirect_import_calls=indirect_import_calls, tls=tls,
                tls_examples=tls_examples, call_sites=call_sites, call_targets=call_targets)


def linkage_stub_ranges(image: ElfImage) -> list[tuple[int, int]]:
    return [(section.address, section.address + section.size) for name, section in image.sections.items()
            if name in ('.plt', '.plt.got', '.plt.sec')]


def sweep(image: ElfImage, workers: int) -> dict:
    stubs = linkage_stub_ranges(image)
    functions = [f for f in image.functions if not any(start <= f[0] < end for start, end in stubs)]
    chunk_size = 2000
    chunks = [functions[i:i + chunk_size] for i in range(0, len(functions), chunk_size)]
    segments = [(s.address, s.file_size, s.offset) for s in image.code_segments]
    merged = dict(swept_ranges=len(functions), instructions=0, decoded=0, truncated=0, import_calls=Counter(),
                  import_jumps=Counter(), indirect_import_calls=Counter(), tls=Counter(), tls_examples={},
                  call_sites=array('Q'), call_targets=array('Q'))
    context = multiprocessing.get_context('fork')
    with ProcessPoolExecutor(max_workers=workers, mp_context=context, initializer=_sweep_init,
                             initargs=(str(image.path), segments, image.plt_stubs, image.got_slot_symbols)) as pool:
        for part in pool.map(_sweep_chunk, chunks):
            for key in ('instructions', 'decoded', 'truncated'):
                merged[key] += part[key]
            for key in ('import_calls', 'import_jumps', 'indirect_import_calls', 'tls'):
                merged[key].update(part[key])
            for category, examples in part['tls_examples'].items():
                merged['tls_examples'].setdefault(category, []).extend(examples)
            merged['call_sites'].extend(part['call_sites'])
            merged['call_targets'].extend(part['call_targets'])
    return merged


@dataclass(eq=False)
class Value:
    kind: str = 'unknown'
    amount: int | None = None
    origin: int | None = None
    size_site: int | None = None
    placement_fill: tuple[int, int] | None = None


@dataclass
class SizeEvidence:
    class_name: str
    kind: str
    size: int
    allocation: int
    size_site: int | None
    construction: int
    construction_kind: str
    function: tuple[int, int]
    pointer: Value = field(repr=False)
    overwritten_by: str | None = None

    def report(self) -> dict:
        return dict(kind=self.kind, size=hex(self.size), allocation_site=hex(self.allocation),
                    size_immediate_site=hex(self.size_site) if self.size_site is not None else None,
                    construction_site=hex(self.construction), construction_kind=self.construction_kind,
                    enclosing_function=[hex(v) for v in self.function], overwritten_by=self.overwritten_by)


class ConstructionTracer:
    def __init__(self, image: ElfImage, primary_address_points: dict[int, str], constructors: dict[int, set[str]]):
        self.image = image
        self.primary_address_points = primary_address_points
        self.constructors = constructors

    def register(self, instruction, operand_register: int) -> str | None:
        return FULL_REGISTER.get(instruction.reg_name(operand_register))

    def trace(self, function: tuple[int, int], wanted: set[str]) -> list[SizeEvidence]:
        values: dict[str, Value] = {}
        found: list[SizeEvidence] = []
        open_evidence: list[tuple[SizeEvidence, int]] = []
        for index, instruction in enumerate(self.image.instructions(*function)):
            mnemonic = instruction.mnemonic
            operands = instruction.operands
            if mnemonic == 'call':
                self._call(instruction, values, wanted, function, found, open_evidence, index)
                continue
            if mnemonic in ('jmp', 'ret', 'ud2', 'int3', 'hlt') or mnemonic.startswith('jmp'):
                values.clear()
                open_evidence.clear()
                continue
            if mnemonic == 'mov' and len(operands) == 2 and operands[0].type == capstone.CS_OP_MEM:
                self._store(instruction, values, wanted, function, found, open_evidence, index)
                continue
            self._transfer(instruction, values)
            open_evidence[:] = [(e, start) for e, start in open_evidence if index - start < FORWARD_WINDOW]
        return found

    def _store(self, instruction, values, wanted, function, found, open_evidence, index) -> None:
        destination, source = instruction.operands
        if source.type != capstone.CS_OP_REG or destination.mem.index or destination.mem.disp:
            return
        base = self.register(instruction, destination.mem.base)
        stored = values.get(self.register(instruction, source.reg) or '')
        if base is None or stored is None or stored.kind != 'vtable':
            return
        pointer = values.get(base)
        if pointer is None:
            return
        stored_class = self.primary_address_points.get(stored.amount)
        for evidence, _ in open_evidence:
            if evidence.pointer is pointer and evidence.class_name != stored_class and evidence.overwritten_by is None:
                evidence.overwritten_by = stored_class
        if stored_class in wanted:
            evidence = self._evidence(stored_class, pointer, instruction.address, 'inlined_vtable_store', function)
            if evidence is not None:
                found.append(evidence)
                open_evidence.append((evidence, index))

    def _call(self, instruction, values, wanted, function, found, open_evidence, index) -> None:
        operand = instruction.operands[0]
        target = operand.imm if operand.type == capstone.CS_OP_IMM else None
        name = self.image.import_target(target) if target is not None else None
        result = Value()
        if name in ALLOCATION_IMPORTS:
            size = values.get('rdi')
            if size is not None and size.kind == 'immediate':
                result = Value('operator_new', size.amount, instruction.address, size.origin)
        elif name == 'memset':
            pointer, fill, length = values.get('rdi'), values.get('rsi'), values.get('rdx')
            if (pointer is not None and fill is not None and fill.kind == 'immediate' and fill.amount == 0
                    and length is not None and length.kind == 'immediate'):
                pointer.placement_fill = (length.amount, instruction.address)
        elif target is not None and target in self.constructors:
            pointer = values.get('rdi')
            for class_name in self.constructors[target] & wanted:
                evidence = self._evidence(class_name, pointer, instruction.address, 'constructor_call', function)
                if evidence is not None:
                    found.append(evidence)
                    open_evidence.append((evidence, index))
        for register in CALLER_SAVED:
            values[register] = Value()
        values['rax'] = result

    def _evidence(self, class_name, pointer, site, construction_kind, function) -> SizeEvidence | None:
        if pointer is None:
            return None
        if pointer.kind == 'operator_new':
            return SizeEvidence(class_name, 'operator_new', pointer.amount, pointer.origin, pointer.size_site, site,
                                construction_kind, function, pointer)
        if pointer.kind == 'pool_slot':
            return SizeEvidence(class_name, 'pool_stride', pointer.amount, pointer.origin, pointer.size_site, site,
                                construction_kind, function, pointer)
        if pointer.placement_fill is not None:
            size, fill_site = pointer.placement_fill
            return SizeEvidence(class_name, 'zero_fill_before_construction', size, fill_site, None, site,
                                construction_kind, function, pointer)
        return None

    def _transfer(self, instruction, values: dict[str, Value]) -> None:
        mnemonic = instruction.mnemonic
        operands = instruction.operands
        destination = (self.register(instruction, operands[0].reg)
                       if operands and operands[0].type == capstone.CS_OP_REG else None)
        if destination is not None and len(operands) == 2:
            source = operands[1]
            if mnemonic == 'mov' and source.type == capstone.CS_OP_IMM:
                values[destination] = Value('immediate', source.imm, instruction.address, instruction.address)
                return
            if mnemonic == 'xor' and source.type == capstone.CS_OP_REG and source.reg == operands[0].reg:
                values[destination] = Value('immediate', 0, instruction.address, instruction.address)
                return
            if mnemonic == 'mov' and source.type == capstone.CS_OP_REG and operands[0].size == 8:
                values[destination] = values.setdefault(self.register(instruction, source.reg) or '', Value())
                return
            if mnemonic == 'lea' and source.type == capstone.CS_OP_MEM:
                values[destination] = self._address(instruction, source, values)
                return
            if mnemonic == 'add' and source.type == capstone.CS_OP_REG and operands[0].size == 8:
                added = values.get(self.register(instruction, source.reg) or '')
                if added is not None and added.kind == 'stride_product':
                    values[destination] = Value('pool_slot', added.amount, instruction.address, added.size_site)
                    return
        if mnemonic == 'imul' and len(operands) == 3 and operands[2].type == capstone.CS_OP_IMM and destination:
            values[destination] = Value('stride_product', operands[2].imm, instruction.address, instruction.address)
            return
        _, written = instruction.regs_access()
        for register in written:
            name = FULL_REGISTER.get(instruction.reg_name(register))
            if name is not None:
                values[name] = Value()

    def _address(self, instruction, memory, values: dict[str, Value]) -> Value:
        if memory.mem.base == capstone.x86.X86_REG_RIP:
            target = instruction.address + instruction.size + memory.mem.disp
            if target in self.primary_address_points:
                return Value('vtable', target, instruction.address)
            return Value()
        if memory.mem.disp or not memory.mem.index or memory.mem.scale != 1:
            return Value()
        parts = [values.get(self.register(instruction, r) or '') for r in (memory.mem.base, memory.mem.index)]
        products = [p for p in parts if p is not None and p.kind == 'stride_product']
        if len(products) == 1:
            return Value('pool_slot', products[0].amount, instruction.address, products[0].size_site)
        return Value()


def documented_class_names() -> list[str]:
    sources = sorted((REPOSITORY / 'research').glob('*.md'))
    sources += [WINDOWS_BUILD / 'RECOVERY.md', WINDOWS_BUILD / 'manifest.json']
    names = set(REQUIRED_CLASSES)
    for source in sources:
        if source.exists():
            for match in re.finditer(r'\bC[A-Z][A-Za-z0-9_]*\b', source.read_text(encoding='utf-8')):
                name = match.group()
                if re.search(r'[a-z]', name):
                    names.add(name)
    return sorted(names)


def windows_object_sizes() -> dict[str, dict]:
    sizes: dict[str, dict] = {}
    manifest_path = WINDOWS_BUILD / 'manifest.json'
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        for class_name, keys in WINDOWS_SIZE_MANIFEST_PATHS.items():
            node = manifest
            for key in keys:
                node = node.get(key) if isinstance(node, dict) else None
            if node is not None:
                sizes[class_name] = dict(size=node, source=f'{manifest_path.relative_to(REPOSITORY)}:{".".join(keys)}')
    recovery_path = WINDOWS_BUILD / 'RECOVERY.md'
    if recovery_path.exists():
        match = re.search(r'country grew 0x[0-9a-f]+ bytes.*?\(size (0x[0-9a-f]+) to (0x[0-9a-f]+)\)',
                          recovery_path.read_text(encoding='utf-8'))
        if match:
            recorded = sizes.setdefault('CCountry', dict(size=match.group(2)))
            recorded['recovery_md'] = dict(previous=match.group(1), current=match.group(2),
                                           source=str(recovery_path.relative_to(REPOSITORY)))
    return sizes


def size_distribution(functions: list[tuple[int, int]]) -> dict:
    sizes = sorted(end - start for start, end in functions)
    buckets: Counter = Counter()
    for size in sizes:
        buckets[1 << max(size - 1, 0).bit_length()] += 1
    quantiles = statistics.quantiles(sizes, n=100)
    return dict(count=len(sizes), total_bytes=sum(sizes), min=sizes[0], max=sizes[-1],
                mean=round(sum(sizes) / len(sizes), 1),
                median=statistics.median(sizes), p90=quantiles[89], p99=quantiles[98],
                histogram_upper_bound={str(k): buckets[k] for k in sorted(buckets)})


def is_named_class(demangled: str) -> bool:
    return not any(marker in demangled for marker in ('$_', 'lambda', '(', '<'))


def class_hints(image: ElfImage, name: str) -> list[str]:
    return sorted({t.demangled for t in image.typeinfos.values()
                   if name.lower() in t.demangled.lower() and t.demangled != name and is_named_class(t.demangled)})[:10]


def resolve_class(image: ElfImage, name: str) -> tuple[str, list[TypeInfo]]:
    exact = image.classes_named(name)
    if exact:
        return 'exact', exact
    ignoring_case = [t for t in image.typeinfos.values() if t.demangled.lower() == name.lower()]
    if ignoring_case:
        return 'ignoring_case', ignoring_case
    nested = [t for t in image.typeinfos.values()
              if is_named_class(t.demangled) and t.demangled.rsplit('::', 1)[-1] == name]
    if len(nested) == 1:
        return 'nested', nested
    templates = [t for t in image.typeinfos.values()
                 if t.demangled.endswith('>') and '(' not in t.demangled
                 and t.demangled.split('<', 1)[0].rsplit('::', 1)[-1] == name]
    if len(templates) == 1:
        return 'template', templates
    return 'absent', []


def template_argument_uses(image: ElfImage, name: str) -> list[str]:
    token = re.compile(rf'(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])')
    uses = sorted({t.demangled for t in image.typeinfos.values()
                   if '<' in t.demangled and token.search(t.demangled.split('<', 1)[1])},
                  key=lambda n: (not n.startswith('NParallelForImpl::CNonBlockingJob'), len(n)))
    return uses


def find_constructor_candidates(image: ElfImage, classes: dict[str, TypeInfo]) -> tuple[dict, dict[int, set[str]]]:
    address_points = {}
    for name, info in classes.items():
        for vtable in image.vtables_by_typeinfo.get(info.address, []):
            if vtable.primary:
                address_points[vtable.address_point] = name
    sites = image.rip_reference_sites(address_points)
    stores: dict[str, list[dict]] = {}
    constructors: dict[int, set[str]] = {}
    for address_point, name in address_points.items():
        for site in sites.get(address_point, []):
            span = image.enclosing(site)
            stores.setdefault(name, []).append(dict(site=site, function=span))
            if span is not None:
                constructors.setdefault(span[0], set()).add(name)
    return stores, constructors


def prove_sizes(image: ElfImage, classes: dict[str, TypeInfo], call_sites: array, call_targets: array) -> dict:
    all_primary = {}
    for vtable in image.vtables:
        if vtable.primary:
            info = image.typeinfos.get(vtable.typeinfo)
            all_primary[vtable.address_point] = info.demangled if info else hex(vtable.typeinfo)
    stores, constructors = find_constructor_candidates(image, classes)
    callers: dict[int, list[int]] = {}
    for site, target in zip(call_sites, call_targets):
        if target in constructors:
            callers.setdefault(target, []).append(site)
    functions_to_trace: dict[tuple[int, int], set[str]] = {}
    for name, entries in stores.items():
        for entry in entries:
            if entry['function'] is not None:
                functions_to_trace.setdefault(entry['function'], set()).add(name)
    for constructor, names in constructors.items():
        for site in callers.get(constructor, []):
            span = image.enclosing(site)
            if span is not None:
                functions_to_trace.setdefault(span, set()).update(names)
    tracer = ConstructionTracer(image, all_primary, constructors)
    evidence: dict[str, list[SizeEvidence]] = {}
    for span, names in sorted(functions_to_trace.items()):
        for item in tracer.trace(span, names):
            evidence.setdefault(item.class_name, []).append(item)
    results = {}
    for name in classes:
        items = evidence.get(name, [])
        accepted = [e for e in items if e.overwritten_by is None]
        strong = sorted({e.size for e in accepted if e.kind in ('operator_new', 'pool_stride')})
        weak = sorted({e.size for e in accepted if e.kind == 'zero_fill_before_construction'})
        results[name] = dict(
            vtable_store_sites=[hex(s['site']) for s in stores.get(name, [])],
            constructor_candidates=sorted(hex(f) for f, n in constructors.items() if name in n),
            constructor_call_sites=sum(len(callers.get(f, [])) for f, n in constructors.items() if name in n),
            proven_sizes=[hex(s) for s in strong],
            zero_fill_sizes=[hex(s) for s in weak],
            size=hex(strong[0]) if len(strong) == 1 else None,
            evidence=[e.report() for e in items])
    return results


def import_categories(image: ElfImage, swept: dict) -> dict:
    imports = sorted(image.imported_symbols)
    categories = {
        'pthread': [n for n in imports if n.startswith('pthread_')],
        'std_thread': [n for n in imports if n.startswith(('_ZNSt6thread', '_ZTINSt6thread', '_ZNSt10this_thread'))],
        'tbb': [n for n in imports if 'tbb' in n.lower()],
        'other_synchronisation': [n for n in imports if n.startswith(('sem_', 'sched_', '__cxa_guard_'))
                                  or 'condition_variable' in n or n in ('syscall', '__cxa_thread_atexit')],
    }
    report = {}
    for category, names in categories.items():
        report[category] = dict(
            imports=len(names),
            call_sites=sum(swept['import_calls'][n] for n in names),
            tail_jumps=sum(swept['import_jumps'][n] for n in names),
            per_import={n: dict(calls=swept['import_calls'][n], tail_jumps=swept['import_jumps'][n],
                                got_indirect_calls=swept['indirect_import_calls'][n]) for n in names})
    return report


def comparison_report(image: ElfImage, swept: dict) -> dict:
    names = [n for n in COMPARISON_IMPORTS if n in image.imported_symbols]
    names += sorted(n for n in image.imported_symbols if 'compare' in n and n not in names)
    return {n: dict(plt=n in image.plt_stubs.values(), calls=swept['import_calls'][n],
                    tail_jumps=swept['import_jumps'][n], got_indirect_calls=swept['indirect_import_calls'][n])
            for n in names}


def tls_report(image: ElfImage, swept: dict) -> dict:
    segment = next((s for s in image.segments if s.kind == 7), None)
    tpoff = sorted({r.symbol for r in image.symbol_relocations.values() if r.kind == 18})
    return dict(
        segment=dict(address=hex(segment.address), initialised_bytes=hex(segment.file_size),
                     total_bytes=hex(segment.memory_size)) if segment else None,
        fs_accesses=sum(swept['tls'].values()),
        fs_by_kind=dict(swept['tls']),
        fs_examples={k: [hex(a) for a in v[:5]] for k, v in swept['tls_examples'].items()},
        tls_get_addr_imported='__tls_get_addr' in image.imported_symbols,
        tls_get_addr_calls=swept['import_calls']['__tls_get_addr'] + swept['indirect_import_calls']['__tls_get_addr'],
        relocations={k: v for k, v in image.relocation_counts.items() if 'TPOFF' in k or 'DTP' in k},
        tpoff_symbols=tpoff,
        model='local-exec and initial-exec (no general-dynamic)' if '__tls_get_addr' not in image.imported_symbols
        else 'general-dynamic present')


def compiler_comments(image: ElfImage) -> list[str]:
    section = image.sections.get('.comment')
    if section is None:
        return []
    raw = image.data[section.offset:section.offset + section.size]
    return [part.decode('latin1') for part in raw.split(b'\0') if part]


def survey(image: ElfImage, workers: int) -> dict:
    timings = {}
    started = time.monotonic()
    functions = image.functions
    timings['functions'] = round(time.monotonic() - started, 2)
    swept = sweep(image, workers)
    timings['sweep'] = round(time.monotonic() - started, 2)
    text = image.sections.get('.text')
    vtables = image.vtables
    names = documented_class_names()
    windows = windows_object_sizes()
    found: dict[str, TypeInfo] = {}
    classes = {}
    for name in names:
        match_kind, matches = resolve_class(image, name)
        if not matches:
            uses = template_argument_uses(image, name)
            classes[name] = dict(present=False, hints=class_hints(image, name),
                                 template_argument_in=len(uses), template_argument_examples=uses[:5])
            continue
        info = matches[0]
        found[name] = info
        report = image.class_report(info)
        primary = [v for v in image.vtables_by_typeinfo.get(info.address, []) if v.primary]
        report.update(present=True, match=match_kind, has_vtable=bool(primary),
                      primary_slots=len(primary[0].slots) if primary else None, primary_vtable_count=len(primary),
                      duplicate_typeinfo_count=len(matches))
        classes[name] = report
    sizes = prove_sizes(image, {n: i for n, i in found.items() if classes[n]['has_vtable']}, swept['call_sites'],
                        swept['call_targets'])
    timings['sizes'] = round(time.monotonic() - started, 2)
    for name, result in sizes.items():
        classes[name]['linux_size'] = result
    for name, recorded in windows.items():
        entry = classes.setdefault(name, dict(present=False))
        entry['windows_size'] = recorded
        linux = entry.get('linux_size', {}).get('size')
        if linux is not None:
            entry['linux_minus_windows'] = hex(int(linux, 16) - int(str(recorded['size']), 16))
    allocation_calls = {n: swept['import_calls'][n] for n in sorted(ALLOCATION_IMPORTS)}
    return dict(
        binary=dict(path=str(image.path), sha256=image.sha256, size=len(image.data), entry=hex(image.entry),
                    needed=image.needed_libraries, compilers=compiler_comments(image)),
        functions=dict(frame_descriptions=len(image.frame_descriptions),
                       search_table_mismatches=image.search_table_mismatches,
                       eh_frame_records=image.eh_frame_record_counts(),
                       with_lsda=sum(d.has_lsda for d in image.frame_descriptions),
                       distinct_ranges=len(functions), text_bytes=text.size if text else None,
                       distribution=size_distribution(functions)),
        sweep=dict(ranges=swept['swept_ranges'],
                   skipped_linkage_stub_ranges=[[hex(a), hex(b)] for a, b in linkage_stub_ranges(image)],
                   instructions=swept['instructions'], decoded_bytes=swept['decoded'],
                   functions_with_undecodable_tail=swept['truncated'], direct_calls=len(swept['call_sites'])),
        relocations=image.relocation_counts,
        plt=dict(stubs=len(image.plt_stubs), imported_symbols=len(image.imported_symbols)),
        rtti=dict(typeinfos=len(image.typeinfos), by_kind=dict(Counter(t.kind for t in image.typeinfos.values())),
                  vtables=len(vtables), primary_vtables=sum(v.primary for v in vtables),
                  secondary_vtables=sum(not v.primary for v in vtables),
                  classes_with_vtable=len(image.vtables_by_typeinfo),
                  typeinfos_without_vtable=dict(Counter(t.kind for t in image.typeinfos.values()
                                                        if t.address not in image.vtables_by_typeinfo)),
                  classes_with_several_primary_vtables=sum(
                      1 for v in image.vtables_by_typeinfo.values() if sum(x.primary for x in v) > 1),
                  pure_virtual_slots=sum(s == '__cxa_pure_virtual' for v in vtables for s in v.slots),
                  imported_slots=sum(isinstance(s, str) for v in vtables for s in v.slots),
                  total_slots=sum(len(v.slots) for v in vtables)),
        classes=classes,
        tls=tls_report(image, swept),
        comparison=comparison_report(image, swept),
        threading=import_categories(image, swept),
        allocation_calls=allocation_calls,
        timings_seconds=timings)


def shortened(text: str, limit: int = 90) -> str:
    return text if len(text) <= limit else text[:limit - 3] + '...'


def summary_markdown(result: dict) -> str:
    functions = result['functions']
    distribution = functions['distribution']
    rtti = result['rtti']
    tls = result['tls']
    lines = [
        '# Linux 4.6.2 survey', '',
        f"Binary SHA-256 `{result['binary']['sha256']}`, {result['binary']['size']:,} bytes.", '',
        '## Functions', '',
        f"- {functions['frame_descriptions']:,} FDEs from `.eh_frame_hdr` ({functions['search_table_mismatches']} "
        f"search-table mismatches; linear `.eh_frame` walk: {functions['eh_frame_records']}); "
        f"{functions['distinct_ranges']:,} distinct ranges, {functions['with_lsda']:,} with an LSDA.",
        f"- Sizes: total {distribution['total_bytes']:,} of `.text` {functions['text_bytes']:,} bytes; min "
        f"{distribution['min']}, median {distribution['median']}, mean {distribution['mean']}, "
        f"p90 {distribution['p90']}, "
        f"p99 {distribution['p99']}, max {distribution['max']:,}.",
        f"- Sweep: {result['sweep']['instructions']:,} instructions, {result['sweep']['direct_calls']:,} direct "
        f"non-import calls, {result['sweep']['functions_with_undecodable_tail']} ranges with an undecodable tail.",
        '', '## RTTI', '',
        f"- {rtti['typeinfos']:,} class typeinfos {rtti['by_kind']}; {rtti['vtables']:,} vtables "
        f"({rtti['primary_vtables']:,} primary, {rtti['secondary_vtables']:,} secondary) over "
        f"{rtti['classes_with_vtable']:,} classes; {rtti['total_slots']:,} slots.",
        '', '## Engine classes', '',
        '| Class | Present | Primary slots | Vtables | Linux size | Evidence | Windows size | Delta |',
        '|---|---|---|---|---|---|---|---|',
    ]
    for name, entry in result['classes'].items():
        size = entry.get('linux_size', {})
        evidence = [e for e in size.get('evidence', []) if e['overwritten_by'] is None
                    and e['kind'] != 'zero_fill_before_construction']
        evidence_text = ', '.join(f"{e['kind']} {e['size']} @ {e['allocation_site']}->{e['construction_site']}"
                                  for e in evidence[:3])
        windows = entry.get('windows_size', {}).get('size', '')
        if not entry.get('present'):
            hints = ', '.join(entry.get('hints', [])[:3])
            template_uses = entry.get('template_argument_examples', [])
            note = (f"; template argument in {entry['template_argument_in']} typeinfos, e.g. "
                    f"`{shortened(template_uses[0])}`" if template_uses else '')
            detail = f" ({'similar: ' + hints if hints else 'no similar name'}{note})"
            lines.append(f"| {name} | no{detail} | | | | | {windows} | |")
            continue
        sizes = size.get('size') or '/'.join(size.get('proven_sizes', [])) or ''
        present = 'yes' if entry.get('match') == 'exact' else f"as {entry['name']}"
        lines.append(f"| {name} | {present} | {entry.get('primary_slots') or ''} | {len(entry['vtables'])} | {sizes} | "
                     f"{evidence_text} | {windows} | {entry.get('linux_minus_windows', '')} |")
    lines += [
        '', '## TLS', '',
        f"- {tls['fs_accesses']:,} `fs:` accesses {tls['fs_by_kind']}; `__tls_get_addr` imported: "
        f"{tls['tls_get_addr_imported']}, calls {tls['tls_get_addr_calls']}; TLS relocations {tls['relocations']} "
        f"({', '.join(tls['tpoff_symbols'])}); segment {tls['segment']}.",
        '', '## Comparison imports', '',
    ]
    for name, entry in result['comparison'].items():
        lines.append(f"- `{name}`: {entry['calls']:,} calls, {entry['tail_jumps']:,} tail jumps, "
                     f"{entry['got_indirect_calls']} GOT-indirect calls.")
    lines += ['', '## Threading imports', '']
    for name, entry in result['threading'].items():
        busiest = sorted(entry['per_import'].items(), key=lambda item: -item[1]['calls'])[:4]
        lines.append(f"- {name}: {entry['imports']} imports, {entry['call_sites']:,} call sites, "
                     f"{entry['tail_jumps']} tail jumps"
                     + (f" (most called: {', '.join(f'`{n}` {c['calls']}' for n, c in busiest)})." if busiest else '.'))
    lines += ['', f"Allocation calls: {result['allocation_calls']}.", '',
              f"Timings (s): {result['timings_seconds']}.", '']
    return '\n'.join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description='Measure the facts a native Linux port depends on.')
    parser.add_argument('--binary', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--expected-sha256', default=LINUX_4_6_2_SHA256)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--workers', type=int, default=max(1, (os.cpu_count() or 2) - 1))
    args = parser.parse_args()
    try:
        image = ElfImage(args.binary, expected_sha256=args.expected_sha256)
    except ValueError as exc:
        parser.exit(2, f'{exc}\n')
    output = args.output_dir or REPOSITORY / 'research' / 'private' / f'4_6_2_{image.sha256[:8]}'
    result = survey(image, args.workers)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'linux_survey.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    (output / 'linux_survey.md').write_text(summary_markdown(result), encoding='utf-8')
    print(f'Wrote {output / "linux_survey.json"} and {output / "linux_survey.md"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
