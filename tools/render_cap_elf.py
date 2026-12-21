import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

import capstone
from capstone import x86

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_image import DEFAULT_BINARY, LINUX_4_6_2_SHA256, ElfImage

UPDATE_SHIP_PARALLEL = 'UpdateShipParallel, created %d random values, last one is %d'
MAX_FPS = 10
RUNNING_WINDOW_MS = 250
MINIMUM_SITES = 5
FIXTURE_MAGIC = b'SMTRNL01'
FIXTURE_KINDS = ('call', 'jump', 'rip', 'fs')
CONSTANT_BYTES = 16
RESULT_CHAIN_DEPTH = 4

INTEGER_ARGUMENTS = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
VECTOR_ARGUMENTS = tuple(f'xmm{i}' for i in range(8))
ARGUMENTS = frozenset(INTEGER_ARGUMENTS + VECTOR_ARGUMENTS)
RESULTS = frozenset(('rax', 'rdx', 'xmm0', 'xmm1'))
CALLER_SAVED = frozenset(('rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11') +
                         tuple(f'xmm{i}' for i in range(16)))
ZEROING_IDIOMS = frozenset(('xor', 'sub', 'pxor', 'xorps', 'xorpd', 'vpxor', 'vxorps', 'vxorpd'))
NORETURN_IMPORT = re.compile(r'^(_Unwind_Resume|__cxa_throw|__cxa_rethrow|__cxa_bad_cast|__cxa_bad_typeid|'
                             r'__stack_chk_fail|abort|exit|_exit|_ZSt9terminatev|_ZSt\d+__throw_\w+)$')
GATE = re.compile(rb'\x80\x3d....\x00(?:\x74.|\x0f\x84....)\x83\x3d....\x01(?:\x75.|\x0f\x85....)', re.S)
LEGACY_GPR = {name: family for family, names in dict(
    rax=('rax', 'eax', 'ax', 'al', 'ah'), rbx=('rbx', 'ebx', 'bx', 'bl', 'bh'),
    rcx=('rcx', 'ecx', 'cx', 'cl', 'ch'), rdx=('rdx', 'edx', 'dx', 'dl', 'dh'),
    rsi=('rsi', 'esi', 'si', 'sil'), rdi=('rdi', 'edi', 'di', 'dil'),
    rbp=('rbp', 'ebp', 'bp', 'bpl'), rsp=('rsp', 'esp', 'sp', 'spl')).items() for name in names}


def fail(message):
    raise SystemExit(f'render_cap_elf: {message}')


def canonical(name):
    if name in LEGACY_GPR:
        return LEGACY_GPR[name]
    numbered = re.fullmatch(r'r(\d+)[dwb]?', name)
    if numbered:
        return f'r{numbered[1]}'
    vector = re.fullmatch(r'[xyz]mm(\d+)', name)
    if vector:
        return f'xmm{vector[1]}'
    return name


def register_names(ins, registers):
    return {canonical(ins.reg_name(r)) for r in registers}


def is_call(ins):
    return ins.mnemonic == 'call'


def immediate_target(ins):
    if ins.operands and ins.operands[0].type == capstone.CS_OP_IMM:
        return ins.operands[0].imm
    return None


def accesses(ins):
    operands = ins.operands
    if ins.mnemonic == 'nop':
        return set(), set()
    if ins.mnemonic in ZEROING_IDIOMS and len(operands) == 2 and all(o.type == capstone.CS_OP_REG for o in operands) \
            and operands[0].reg == operands[1].reg:
        return set(), register_names(ins, [operands[0].reg])
    read, written = ins.regs_access()
    reads = register_names(ins, read) - {'rsp', 'rip'}
    if is_call(ins):
        return reads, set(CALLER_SAVED)
    return reads, register_names(ins, written) - {'rsp', 'rip', 'rflags'}


def branch_kind(ins):
    if ins.group(capstone.CS_GRP_RET):
        return 'ret'
    if ins.mnemonic in ('ud2', 'int3', 'hlt'):
        return 'trap'
    if ins.mnemonic == 'jmp':
        return 'jmp' if immediate_target(ins) is not None else 'indirect'
    if ins.group(capstone.CS_GRP_JUMP):
        return 'jcc'
    if is_call(ins):
        return 'call'
    return 'plain'


@dataclass
class Block:
    start: int
    instructions: list
    successors: list = field(default_factory=list)
    exit: str | None = None


class ControlFlow:
    def __init__(self, image, start, end):
        self.image = image
        self.start, self.end = start, end
        self.listing = list(image.instructions(start, end))
        if sum(i.size for i in self.listing) != end - start:
            fail(f'{start:#x}: the routine does not decode whole')
        self.addresses = {i.address for i in self.listing}
        leaders = {start}
        for ins in self.listing:
            kind = branch_kind(ins)
            target = immediate_target(ins)
            if kind in ('jcc', 'jmp') and target is not None and start <= target < end:
                if target not in self.addresses:
                    fail(f'{ins.address:#x}: a branch lands inside an instruction')
                leaders.add(target)
            if kind in ('jcc', 'jmp', 'ret', 'indirect', 'trap') or (kind == 'call' and self.noreturn(ins)):
                leaders.add(ins.address + ins.size)
        self.blocks = {}
        current = None
        for ins in self.listing:
            if ins.address in leaders:
                current = Block(ins.address, [])
                self.blocks[ins.address] = current
            current.instructions.append(ins)
        for block in self.blocks.values():
            self.link(block)
        self.reachable = self.walk()

    def noreturn(self, ins):
        target = immediate_target(ins)
        name = self.image.import_target(target) if target is not None else None
        return bool(name and NORETURN_IMPORT.match(name))

    def link(self, block):
        last = block.instructions[-1]
        after = last.address + last.size
        kind = branch_kind(last)
        target = immediate_target(last)
        inside = target is not None and self.start <= target < self.end
        if kind == 'ret':
            block.exit = 'ret'
        elif kind == 'trap':
            block.exit = 'trap'
        elif kind == 'indirect':
            block.exit = 'indirect'
        elif kind == 'jmp':
            if inside:
                block.successors.append(target)
            else:
                block.exit = 'tail'
        elif kind == 'call' and self.noreturn(last):
            block.exit = 'noreturn'
        else:
            if kind == 'jcc':
                if inside:
                    block.successors.append(target)
                else:
                    block.exit = 'tail'
            if after in self.blocks:
                block.successors.append(after)
            elif after < self.end:
                fail(f'{after:#x}: fall-through into no block')

    def walk(self):
        seen, stack = set(), [self.start]
        while stack:
            address = stack.pop()
            if address in seen:
                continue
            seen.add(address)
            stack.extend(self.blocks[address].successors)
        return seen

    def has_indirect_jump(self):
        return any(self.blocks[b].exit == 'indirect' for b in self.reachable)

    def block_of(self, address):
        starts = sorted(self.blocks)
        i = bisect.bisect_right(starts, address) - 1
        block = self.blocks[starts[i]]
        for index, ins in enumerate(block.instructions):
            if ins.address == address:
                return block, index
        fail(f'{address:#x}: not an instruction of {self.start:#x}')

    def entry_reads(self):
        state = {self.start: frozenset()}
        work = [self.start]
        reads = set()
        while work:
            address = work.pop()
            written = set(state[address])
            block = self.blocks[address]
            for ins in block.instructions:
                read, wrote = accesses(ins)
                reads |= (read & ARGUMENTS) - written
                written |= wrote
            for successor in block.successors:
                previous = state.get(successor)
                merged = frozenset(written) if previous is None else previous & written
                if merged != previous:
                    state[successor] = merged
                    work.append(successor)
        return reads

    def defined_before(self, site):
        site_block, site_index = self.block_of(site)
        may = {self.start: frozenset(ARGUMENTS)}
        must = {self.start: frozenset(ARGUMENTS)}
        work = [self.start]
        while work:
            address = work.pop()
            block = self.blocks[address]
            possible, certain = set(may[address]), set(must[address])
            for ins in block.instructions:
                _, wrote = accesses(ins)
                if is_call(ins):
                    possible, certain = set(), set()
                else:
                    possible |= wrote & ARGUMENTS
                    certain |= wrote & ARGUMENTS
            for successor in block.successors:
                old_may, old_must = may.get(successor), must.get(successor)
                new_may = frozenset(possible) if old_may is None else old_may | possible
                new_must = frozenset(certain) if old_must is None else old_must & certain
                if new_may != old_may or new_must != old_must:
                    may[successor], must[successor] = new_may, new_must
                    work.append(successor)
        if site_block.start not in may:
            return None
        possible, certain = set(may[site_block.start]), set(must[site_block.start])
        for ins in site_block.instructions[:site_index]:
            _, wrote = accesses(ins)
            if is_call(ins):
                possible, certain = set(), set()
            else:
                possible |= wrote & ARGUMENTS
                certain |= wrote & ARGUMENTS
        return possible, certain

    def result_use(self, site):
        block, index = self.block_of(site)
        outcomes = set()
        seen = set()
        work = [(block.start, index + 1, frozenset())]
        while work:
            address, position, written = work.pop()
            if (address, position, written) in seen:
                continue
            seen.add((address, position, written))
            current = self.blocks[address]
            written = set(written)
            stopped = False
            for ins in current.instructions[position:]:
                read, wrote = accesses(ins)
                if (read & RESULTS) - written:
                    outcomes.add(('read', ins.address))
                    stopped = True
                    break
                if is_call(ins):
                    stopped = True
                    break
                written |= wrote & RESULTS
                if RESULTS <= written:
                    stopped = True
                    break
            if stopped:
                continue
            if current.exit in ('ret', 'tail'):
                if RESULTS - written:
                    outcomes.add(('returned', current.instructions[-1].address))
                continue
            if current.exit == 'indirect':
                outcomes.add(('unknown', current.instructions[-1].address))
                continue
            for successor in current.successors:
                work.append((successor, 0, frozenset(written)))
        return outcomes

    def returns_without_result(self):
        seen, work = set(), [self.start]
        while work:
            address = work.pop()
            if address in seen:
                continue
            seen.add(address)
            block = self.blocks[address]
            clean = True
            for ins in block.instructions:
                _, wrote = accesses(ins)
                if is_call(ins) or wrote & RESULTS:
                    clean = False
                    break
            if not clean:
                continue
            if block.exit == 'ret':
                return True
            work.extend(block.successors)
        return False

    def stack_argument_reads(self):
        depth, framed = 0, False
        for ins in self.listing:
            if ins.mnemonic == 'push':
                depth += 8
            elif ins.mnemonic == 'sub' and ins.op_str.startswith('rsp, ') and ins.operands[1].type == capstone.CS_OP_IMM:
                depth += ins.operands[1].imm
            elif ins.mnemonic == 'mov' and ins.op_str == 'rbp, rsp':
                framed = True
            else:
                break
        found = []
        for ins in self.listing:
            if ins.address not in self.reachable_instructions():
                continue
            for operand in ins.operands:
                if operand.type != capstone.CS_OP_MEM:
                    continue
                base = canonical(ins.reg_name(operand.mem.base)) if operand.mem.base else None
                if base == 'rsp' and operand.mem.disp >= depth + 8 or framed and base == 'rbp' and operand.mem.disp >= 16:
                    found.append(ins.address)
        return found

    def reachable_instructions(self):
        if not hasattr(self, '_reachable_instructions'):
            self._reachable_instructions = {i.address for b in self.reachable for i in self.blocks[b].instructions}
        return self._reachable_instructions


class Discovery:
    def __init__(self, image):
        self.image = image
        self.flows = {}

    def routine_span(self, start):
        span = self.image.enclosing(start)
        if not span or span[0] != start:
            fail(f'{start:#x}: no frame description starts here')
        starts = self.image.starts
        i = bisect.bisect_right(starts, start)
        if i < len(starts) and starts[i] < span[1]:
            fail(f'{start:#x}: another frame description starts inside the routine')
        return span

    def flow(self, start):
        if start not in self.flows:
            span = self.routine_span(start)
            self.flows[start] = ControlFlow(self.image, *span)
        return self.flows[start]

    def flow_around(self, address):
        span = self.image.enclosing(address)
        if not span:
            fail(f'{address:#x}: outside every frame description')
        return self.flow(span[0])

    def preceding(self, address, count):
        flow = self.flow_around(address)
        listing = flow.listing
        index = next((i for i, ins in enumerate(listing) if ins.address == address), None)
        if index is None:
            return None
        return listing[max(0, index - count):index]

    def due_site(self, address):
        listing = list(self.image.cs.disasm(self.image.read(address, 96), address))
        if len(listing) < 8:
            return None
        flag_compare, flag_skip, ticks_compare, ticks_skip = listing[:4]
        flag = self.image.rip_target(flag_compare)
        ticks = self.image.rip_target(ticks_compare)
        skip = immediate_target(flag_skip)
        if flag is None or ticks is None or skip is None or immediate_target(ticks_skip) != skip:
            return None
        if flag_compare.mnemonic != 'cmp' or not flag_compare.op_str.startswith('byte ptr [rip') or \
                not flag_compare.op_str.endswith(', 0'):
            return None
        if ticks_compare.mnemonic != 'cmp' or not ticks_compare.op_str.startswith('dword ptr [rip') or \
                not ticks_compare.op_str.endswith(', 1'):
            return None
        index = 4
        while index < 7 and listing[index].mnemonic == 'mov' and len(listing[index].operands) == 2 and \
                listing[index].operands[0].type == capstone.CS_OP_REG and \
                listing[index].operands[1].type == capstone.CS_OP_MEM and \
                canonical(listing[index].reg_name(listing[index].operands[1].mem.base)) in ('rsp', 'rbp'):
            index += 1
        object_compare, object_skip = listing[index], listing[index + 1]
        if object_compare.mnemonic != 'cmp' or not object_compare.op_str.startswith('byte ptr [') or \
                not object_compare.op_str.endswith(', 0') or object_compare.operands[0].type != capstone.CS_OP_MEM:
            return None
        memory = object_compare.operands[0].mem
        if memory.base in (0, x86.X86_REG_RIP) or memory.index != 0 or object_skip.mnemonic != 'je' or \
                immediate_target(object_skip) != skip:
            return None
        rest = listing[index + 2:]
        if rest[0].mnemonic == 'call' and immediate_target(rest[0]) is not None:
            after = rest[0].address + rest[0].size
            joins = skip == after or (rest[1].mnemonic == 'jmp' and immediate_target(rest[1]) == skip)
            if not joins:
                return None
            return dict(address=address, kind='call', call=rest[0].address, routine=immediate_target(rest[0]),
                        flag=flag, ticks=ticks, object_field=memory.disp)
        cursor = 0
        while cursor < len(rest) and (rest[cursor].mnemonic == 'pop' or
                                      (rest[cursor].mnemonic == 'add' and rest[cursor].op_str.startswith('rsp, '))):
            cursor += 1
        if cursor and cursor < len(rest) and rest[cursor].mnemonic == 'jmp' and immediate_target(rest[cursor]) is not None \
                and skip == rest[cursor].address + rest[cursor].size:
            return dict(address=address, kind='tail', call=rest[cursor].address, routine=immediate_target(rest[cursor]),
                        flag=flag, ticks=ticks, object_field=memory.disp)
        return None

    def gate_field(self, site):
        before = self.preceding(site['address'], 2)
        if not before or len(before) != 2:
            return None
        compare, skip = before
        if compare.mnemonic != 'cmp' or not compare.op_str.startswith('byte ptr [') or not compare.op_str.endswith(', 0'):
            return None
        memory = compare.operands[0].mem
        if memory.base in (0, x86.X86_REG_RIP) or memory.index != 0:
            return None
        flag_skip = self.image.cs.disasm(self.image.read(site['address'], 16), site['address'])
        first_skip = immediate_target(list(flag_skip)[1])
        if skip.mnemonic != 'je' or immediate_target(skip) != first_skip:
            return None
        return memory.disp

    def render_frame(self):
        candidates, partial = [], []
        for base, code in self.image.code_chunks():
            for match in GATE.finditer(code):
                site = self.due_site(base + match.start())
                if site is None:
                    partial.append(base + match.start())
                else:
                    candidates.append(site)
        if not candidates:
            fail('RenderFrame: no render-if-due site')
        agreements = {(s['routine'], s['flag'], s['ticks'], s['object_field']) for s in candidates}
        if len(agreements) != 1:
            fail('RenderFrame: render-if-due sites disagree: ' +
                 ', '.join(f'call {r:#x} flag {f:#x} ticks {t:#x} field {o:#x}' for r, f, t, o in sorted(agreements)))
        (routine, flag, ticks, object_field), = agreements
        for site in candidates:
            site['gate_field'] = self.gate_field(site)
        gated = [s for s in candidates if s['kind'] == 'call' and s['gate_field'] is not None]
        gates = {s['gate_field'] for s in gated}
        if len(gates) != 1:
            fail(f'RenderFrame: the gated call sites test {len(gates)} different fields (expected 1)')
        gate, = gates
        if len(gated) < MINIMUM_SITES:
            fail(f'RenderFrame: only {len(gated)} gated call sites')
        self.require_gate_byte(routine, gate)
        variants = self.flag_variants(flag, ticks, routine, partial)
        return dict(routine=routine, flag=flag, ticks=ticks, object_field=object_field, gate_field=gate,
                    sites=candidates, gated=gated, partial_matches=len(partial), variants=variants)

    def require_gate_byte(self, routine, gate):
        flow = self.flow(routine)
        sets = restores = 0
        for ins in flow.listing:
            if ins.mnemonic != 'mov' or len(ins.operands) != 2 or ins.operands[0].type != capstone.CS_OP_MEM:
                continue
            memory = ins.operands[0].mem
            if memory.disp != gate or memory.base in (0, x86.X86_REG_RIP) or ins.operands[0].size != 1:
                continue
            if ins.operands[1].type == capstone.CS_OP_IMM and ins.operands[1].imm == 1:
                sets += 1
            elif ins.operands[1].type == capstone.CS_OP_REG:
                restores += 1
        if not sets or not restores:
            fail(f'RenderFrame {routine:#x}: does not set and restore the +{gate:#x} byte its call sites test')

    def flag_variants(self, flag, ticks, routine, partial):
        same_globals = []
        for address in partial:
            head = list(self.image.cs.disasm(self.image.read(address, 32), address))[:3]
            if len(head) == 3 and self.image.rip_target(head[0]) == flag and self.image.rip_target(head[2]) == ticks:
                same_globals.append(address)
        reaching = []
        for address in same_globals:
            listing = list(self.image.cs.disasm(self.image.read(address, 64), address))
            if any(immediate_target(i) == routine for i in listing if i.mnemonic in ('call', 'jmp')):
                reaching.append(address)
        return dict(with_the_same_globals=[hex(a) for a in same_globals],
                    of_which_branch_to_render_frame_within_64_bytes=[hex(a) for a in reaching])

    def micro_update(self):
        strings = self.image.string_table('^' + re.escape(UPDATE_SHIP_PARALLEL) + '$')
        if len(strings) != 1:
            fail(f'UpdateShipParallel: {len(strings)} copies of its log string (expected 1)')
        sites = self.image.rip_reference_sites(strings).get(next(iter(strings)), [])
        users = {self.image.enclosing(s)[0] for s in sites if self.image.enclosing(s)}
        if len(users) != 1:
            fail(f'UpdateShipParallel: {len(users)} routines name its log string (expected 1)')
        ship_update, = users
        branches = self.image.branch_sites([ship_update]).get(ship_update, [])
        callers = {self.image.enclosing(s)[0] for _, s in branches if self.image.enclosing(s)}
        if len(callers) != 1 or any(kind != 'call' for kind, _ in branches):
            fail(f'micro update: UpdateShipParallel has {len(callers)} calling routines (expected 1, by call)')
        if self.image.relative_relocations and ship_update in set(self.image.relative_relocations.values()):
            fail('micro update: UpdateShipParallel is also taken by address')
        return callers.pop(), ship_update

    def describe(self, start):
        span = self.routine_span(start)
        size = span[1] - start
        code = self.image.read(start, size)
        return dict(rva=hex(start), size=size, sha256=hashlib.sha256(code).hexdigest(),
                    externals=[dict(kind=k, offset=hex(o), target=hex(t)) for k, o, t in externals(self.image, code, start)])

    def references(self, routine):
        return self.image.branch_sites([routine]).get(routine, [])

    def address_taken(self, routine):
        taken = [hex(a) for a, v in self.image.relative_relocations.items() if v == routine]
        return taken + [hex(s) for s in self.image.rip_reference_sites([routine]).get(routine, [])]

    def stored_function(self, lea):
        listing = list(self.image.cs.disasm(self.image.read(lea, 48), lea))
        if not listing or listing[0].mnemonic != 'lea' or listing[0].operands[0].type != capstone.CS_OP_REG:
            return None
        register = canonical(listing[0].reg_name(listing[0].operands[0].reg))
        for ins in listing[1:4]:
            if ins.mnemonic == 'mov' and len(ins.operands) == 2 and ins.operands[0].type == capstone.CS_OP_MEM and \
                    ins.operands[1].type == capstone.CS_OP_REG and \
                    canonical(ins.reg_name(ins.operands[1].reg)) == register and ins.operands[0].mem.index == 0:
                return canonical(ins.reg_name(ins.operands[0].mem.base)), ins.operands[0].mem.disp
        return None

    def std_function_invoker(self, function):
        if any(v == function for v in self.image.relative_relocations.values()):
            return False
        leas = self.image.rip_reference_sites([function]).get(function, [])
        if not leas:
            return False
        for lea in leas:
            slot = self.stored_function(lea)
            if slot is None:
                return False
            base, offset = slot
            managers = []
            for candidate in range(lea - 0x30, lea + 0x30):
                head = next(self.image.cs.disasm(self.image.read(candidate, 7), candidate), None)
                if head is None or head.mnemonic != 'lea' or head.size != 7 or candidate == lea:
                    continue
                target = self.image.rip_target(head)
                if target is None or not self.image.is_code(target) or self.image.enclosing(target) is None or \
                        self.image.enclosing(target)[0] != target:
                    continue
                if self.stored_function(candidate) == (base, offset - 8):
                    managers.append(target)
            if len(set(managers)) != 1:
                return False
        return True

    def result_readers(self, routine):
        readers, unknown, opaque, chain, invokers, callbacks = [], [], [], [], [], []
        pending, seen = [(routine, 0)], {routine}
        while pending:
            current, depth = pending.pop()
            onward = set()
            for kind, site in self.references(current):
                caller = self.flow_around(site)
                if kind == 'jump':
                    onward.add(caller.start)
                    continue
                for outcome, where in caller.result_use(site):
                    if outcome == 'read':
                        readers.append((hex(site), hex(where)))
                    elif outcome == 'unknown':
                        unknown.append((hex(site), hex(where)))
                    else:
                        onward.add(caller.start)
            for function in sorted(onward - seen):
                seen.add(function)
                chain.append(hex(function))
                if self.address_taken(function):
                    if self.flow(function).returns_without_result():
                        callbacks.append(hex(function))
                    elif self.std_function_invoker(function):
                        invokers.append(hex(function))
                    else:
                        opaque.append(hex(function))
                elif depth + 1 >= RESULT_CHAIN_DEPTH:
                    fail(f'{routine:#x}: its result is passed on further than {RESULT_CHAIN_DEPTH} callers')
                else:
                    pending.append((function, depth + 1))
        return readers, unknown, opaque, chain, invokers, callbacks

    def signature(self, routine):
        flow = self.flow(routine)
        reads = flow.entry_reads()
        stack = flow.stack_argument_reads()
        references = self.references(routine)
        taken = self.address_taken(routine)
        if taken:
            fail(f'{routine:#x}: its address is taken at {taken[:5]}, so its call sites are not all direct')
        may, must, undetermined = set(), None, []
        for kind, site in references:
            defined = self.flow_around(site).defined_before(site)
            if defined is None:
                undetermined.append(hex(site))
                continue
            possible, certain = defined
            may |= possible
            must = set(certain) if must is None else must & certain
        if undetermined:
            fail(f'{routine:#x}: no path from the caller entry reaches {undetermined[:5]}')
        must = must or set()
        if not reads <= must:
            fail(f'{routine:#x}: reads {sorted(reads - must)} that not every caller sets')
        if stack:
            fail(f'{routine:#x}: reads stack arguments at {[hex(s) for s in stack]}')
        readers, unknown, opaque, chain, invokers, callbacks = self.result_readers(routine)
        if readers:
            fail(f'{routine:#x}: callers read its result at {readers[:5]}')
        if unknown:
            fail(f'{routine:#x}: a caller leaves through an indirect jump after the call at {unknown[:5]}')
        if opaque:
            fail(f'{routine:#x}: its result is passed on by {opaque[:5]}, whose callers are not all direct')
        integer = [r for r in INTEGER_ARGUMENTS if r in reads]
        if integer != list(INTEGER_ARGUMENTS[:len(integer)]) or reads & set(VECTOR_ARGUMENTS):
            fail(f'{routine:#x}: argument registers {sorted(reads)} are not a plain pointer prefix')
        parameters = ', '.join('void*' for _ in integer) or 'void'
        return dict(sysv=f'void({parameters})', callee_reads=sorted(reads), stack_arguments=[],
                    direct_references=len(references), calls=sum(1 for k, _ in references if k == 'call'),
                    tail_jumps=sum(1 for k, _ in references if k == 'jump'), address_taken=[],
                    callers_may_set=sorted(may), callers_always_set=sorted(must), result_read=False,
                    result_passed_on_through=chain, result_passed_on_through_std_function_invokers=invokers,
                    result_passed_on_through_callbacks_with_a_resultless_return=callbacks,
                    indirect_jump_in_routine=flow.has_indirect_jump())


def externals(image, code, start):
    found, starts, internal = [], set(), []
    decoded = 0
    for ins in image.cs.disasm(code, start):
        starts.add(ins.address)
        decoded += ins.size
        offset = ins.address - start
        if (ins.mnemonic == 'call' or ins.mnemonic.startswith('j')) and ins.operands[0].type == capstone.CS_OP_IMM:
            target = ins.operands[0].imm
            if start <= target < start + len(code):
                internal.append(target)
            else:
                found.append(('call' if ins.mnemonic == 'call' else 'jump', offset, target))
        for op in ins.operands:
            if op.type == capstone.CS_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                found.append(('rip', offset, ins.address + ins.size + op.mem.disp))
            if op.type == capstone.CS_OP_MEM and op.mem.segment == x86.X86_REG_FS:
                found.append(('fs', offset, op.mem.disp))
            if op.type == capstone.CS_OP_MEM and op.mem.segment == x86.X86_REG_GS:
                fail(f'{ins.address:#x}: a gs: operand in a Linux routine')
    if decoded != len(code):
        fail(f'incomplete decode at {start:#x}')
    if any(t not in starts for t in internal):
        fail(f'internal branch into the middle of an instruction at {start:#x}')
    return found


def external_records(image, code, start):
    records = []
    reviewed = externals(image, code, start)
    index = 0
    for ins in image.cs.disasm(code, start):
        while index < len(reviewed) and reviewed[index][1] == ins.address - start:
            kind, offset, target = reviewed[index]
            if kind in ('call', 'jump'):
                if ins.size != 5 and not (ins.size == 6 and ins.bytes[0] == 0x0f):
                    fail(f'{start + offset:#x}: only rel32 branches leave a routine')
                displacement = offset + ins.size - 4
            else:
                displacement = offset + ins.disp_offset
            records.append((FIXTURE_KINDS.index(kind), offset, displacement, target))
            index += 1
    if index != len(reviewed):
        fail(f'{start:#x}: external references out of order')
    return records


def discover(image):
    discovery = Discovery(image)
    frame = discovery.render_frame()
    tick, ship_update = discovery.micro_update()
    if tick == frame['routine']:
        fail('RenderFrame and the micro update are one routine')
    frame_signature = discovery.signature(frame['routine'])
    tick_signature = discovery.signature(tick)
    in_tick = [s for s in frame['sites'] if image.enclosing(s['address'])[0] == tick]
    section = dict(render_frame=discovery.describe(frame['routine']), micro_update=discovery.describe(tick),
                   call_sites=len(frame['gated']), max_fps=MAX_FPS, running_window_ms=RUNNING_WINDOW_MS)
    evidence = dict(
        render_frame=dict(
            rva=hex(frame['routine']), signature=frame_signature,
            render_if_due=dict(
                flag_global=hex(frame['flag']), ticks_per_turn_global=hex(frame['ticks']),
                object_field=hex(frame['object_field']), gate_field=hex(frame['gate_field']),
                gated_call_sites=len(frame['gated']),
                all_sites=len(frame['sites']),
                by_kind={k: sum(1 for s in frame['sites'] if s['kind'] == k) for k in ('call', 'tail')},
                ungated_sites=[hex(s['address']) for s in frame['sites'] if s['gate_field'] is None],
                gated_site_rvas=[hex(s['address']) for s in frame['gated']],
                partial_matches=frame['partial_matches'], variants=frame['variants'])),
        micro_update=dict(rva=hex(tick), update_ship_parallel=hex(ship_update), signature=tick_signature,
                          render_if_due_sites_inside=len(in_tick)))
    return section, evidence


def load_image(path, expected):
    try:
        return ElfImage(Path(path), expected_sha256=expected)
    except ValueError as error:
        fail(str(error))


def fixture(image, section, output):
    data = bytearray(FIXTURE_MAGIC)
    data += struct.pack('<III', section['call_sites'], section['max_fps'], section['running_window_ms'])
    constants = {}
    for name in ('render_frame', 'micro_update'):
        routine = section[name]
        start, size = int(routine['rva'], 16), routine['size']
        code = image.read(start, size)
        if len(code) != size or hashlib.sha256(code).hexdigest() != routine['sha256']:
            fail(f'{name}: bytes differ from the section')
        reviewed = [(e['kind'], int(e['offset'], 16), int(e['target'], 16)) for e in routine['externals']]
        if externals(image, code, start) != reviewed:
            fail(f'{name}: external references differ from the section')
        records = external_records(image, code, start)
        data += struct.pack('<QI', start, size) + routine['sha256'].encode() + struct.pack('<I', len(records)) + code
        for kind, offset, displacement, target in records:
            data += struct.pack('<IIIQ', kind, offset, displacement, target)
            segment = image.segment_of(target) if kind == FIXTURE_KINDS.index('rip') else None
            if segment is not None and not segment.flags & 2 and target + CONSTANT_BYTES <= segment.address + segment.file_size:
                constants[target] = image.read(target, CONSTANT_BYTES)
    data += struct.pack('<I', len(constants))
    for target, raw in sorted(constants.items()):
        data += struct.pack('<QI', target, len(raw)) + raw
    output.mkdir(parents=True, exist_ok=True)
    (output / 'render_cap_linux.bin').write_bytes(bytes(data))
    record = dict(executable_sha256=image.sha256, game_launched=False, fixture='render_cap_linux.bin',
                  sha256=hashlib.sha256(data).hexdigest(), read_only_constants=len(constants))
    (output / 'render_cap_linux_fixture.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    print(f'Wrote {output / "render_cap_linux.bin"}; game was not launched')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--expected-sha256', default=LINUX_4_6_2_SHA256)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--section', type=Path)
    parser.add_argument('--fixture', type=Path)
    args = parser.parse_args()
    image = load_image(args.exe, args.expected_sha256)
    if args.fixture:
        fixture(image, json.loads(args.fixture.read_text(encoding='utf-8')), args.output)
        return
    section, evidence = discover(image)
    report = dict(executable_sha256=image.sha256, game_launched=False, status='discovery report, not a manifest',
                  render_cap=section, evidence=evidence)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    if args.section:
        args.section.parent.mkdir(parents=True, exist_ok=True)
        args.section.write_text(json.dumps(section, indent=2) + '\n', encoding='utf-8')
    frame, tick = evidence['render_frame'], evidence['micro_update']
    print(f'RenderFrame {frame["rva"]} {frame["signature"]["sysv"]} ({section["call_sites"]} gated call sites, '
          f'{frame["render_if_due"]["all_sites"]} in all); micro update {tick["rva"]} {tick["signature"]["sysv"]}; '
          f'wrote {args.output}')


if __name__ == '__main__':
    main()
