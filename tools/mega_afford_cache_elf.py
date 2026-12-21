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
from render_cap_elf import (CALLER_SAVED, FIXTURE_KINDS, INTEGER_ARGUMENTS, VECTOR_ARGUMENTS, Discovery, accesses,
                            canonical, external_records, externals, immediate_target)

CAN_QUEUE_TEXT = 'FLEETORDER_MEGASTRUCTURE_REPLICATE'
FULL_COST = 100000
RANDOM_SECOND_SEED = 0x5ea6ba9f
WINDOWS_FIRST_SEED_FACTOR = 0x4ad685b3
RANDOM_FIRST_SEED_FACTOR = -WINDOWS_FIRST_SEED_FACTOR & 0xffffffff
RANDOM_MIX_FACTORS = (0x68e31da4, 0x1b56c4e9, 0x92d68ca2)
MODULE_CLASS = 'CStandardEconomyCountryModule'
FORWARDED_ARGUMENTS = 7
REGISTER_ARGUMENTS = len(INTEGER_ARGUMENTS)
SMALL_CODE_CONSTANT_LIMIT = 1024
DETOUR_PATCH_BYTES = 14
FIXTURE_MAGIC = b'SMTMAL01'
ROUTINE_NAMES = ('can_afford', 'find_best')


def fail(message):
    raise SystemExit(f'mega_afford_cache_elf: {message}')


def require(condition, message):
    if not condition:
        fail(message)


def offset_term(term, displacement):
    if displacement == 0:
        return term
    if term[0] in ('stack', 'global', 'constant'):
        return term[0], term[1] + displacement
    if term[0] == 'sum':
        return offset_term(term[1], term[2] + displacement)
    return 'sum', term, displacement


class ValueFlow:
    def __init__(self, flow):
        self.flow = flow
        entry = {register: ('argument', register) for register in INTEGER_ARGUMENTS + VECTOR_ARGUMENTS}
        entry['rsp'] = ('stack', 0)
        self.entries = {flow.start: (entry, {})}
        work = [flow.start]
        while work:
            address = work.pop()
            registers, slots = self.entries[address]
            state = dict(registers), dict(slots)
            for instruction in flow.blocks[address].instructions:
                self.step(instruction, state)
            for successor in flow.blocks[address].successors:
                merged = self.merge(successor, self.entries.get(successor), state)
                if merged != self.entries.get(successor):
                    self.entries[successor] = merged
                    work.append(successor)

    def merge(self, block, previous, state):
        if previous is None:
            return dict(state[0]), dict(state[1])
        merged = []
        for index in (0, 1):
            merged.append({key: value if state[index].get(key) == value else ('merged', block, key)
                           for key, value in previous[index].items() if key in state[index]})
        return tuple(merged)

    def before(self, address):
        block, index = self.flow.block_of(address)
        require(block.start in self.entries, f'{address:#x} is not reached from the routine entry')
        registers, slots = self.entries[block.start]
        state = dict(registers), dict(slots)
        for instruction in block.instructions[:index]:
            self.step(instruction, state)
        return state

    def reached(self):
        for address in sorted(self.entries):
            registers, slots = self.entries[address]
            state = dict(registers), dict(slots)
            for instruction in self.flow.blocks[address].instructions:
                yield instruction, state
                self.step(instruction, state)

    def register(self, state, instruction, register):
        name = canonical(instruction.reg_name(register))
        return state[0].get(name, ('entry', name))

    def address(self, instruction, operand, state):
        memory = operand.mem
        if memory.segment in (x86.X86_REG_FS, x86.X86_REG_GS):
            return 'thread', memory.disp
        if memory.base == x86.X86_REG_RIP:
            return 'global', instruction.address + instruction.size + memory.disp
        base = self.register(state, instruction, memory.base) if memory.base else ('constant', 0)
        if memory.index:
            index = self.register(state, instruction, memory.index)
            return offset_term(('indexed', base, index, memory.scale), memory.disp)
        return offset_term(base, memory.disp)

    def value(self, instruction, operand, state):
        if operand.type == capstone.CS_OP_IMM:
            return 'constant', operand.imm
        if operand.type == capstone.CS_OP_REG:
            return self.register(state, instruction, operand.reg)
        address = self.address(instruction, operand, state)
        if address[0] == 'stack' and address[1] in state[1]:
            return state[1][address[1]]
        return 'load', address, operand.size

    def step(self, instruction, state):
        registers, slots = state
        operands = instruction.operands
        mnemonic = instruction.mnemonic
        if mnemonic == 'push':
            pushed = self.value(instruction, operands[0], state)
            registers['rsp'] = offset_term(registers['rsp'], -8)
            if registers['rsp'][0] == 'stack':
                slots[registers['rsp'][1]] = pushed
            return
        if mnemonic == 'pop':
            top = registers['rsp']
            registers[canonical(instruction.reg_name(operands[0].reg))] = \
                slots.get(top[1], ('load', top, 8)) if top[0] == 'stack' else ('load', top, 8)
            registers['rsp'] = offset_term(top, 8)
            return
        if mnemonic == 'call':
            for register in CALLER_SAVED:
                registers[register] = ('returned' if register in ('rax', 'xmm0') else 'clobbered', instruction.address, register)
            return
        if mnemonic == 'cmp':
            registers['flags'] = ('compared', self.value(instruction, operands[0], state),
                                  self.value(instruction, operands[1], state))
            return
        if len(operands) == 2 and operands[0].type == capstone.CS_OP_REG:
            target = canonical(instruction.reg_name(operands[0].reg))
            partial = operands[0].size < 4
            same = operands[1].type == capstone.CS_OP_REG and operands[1].reg == operands[0].reg
            if mnemonic in ('mov', 'movabs', 'movsxd', 'movzx', 'movss', 'movaps', 'movups', 'cdqe') and not partial:
                registers[target] = self.value(instruction, operands[1], state)
                return
            if mnemonic == 'lea':
                registers[target] = self.address(instruction, operands[1], state)
                return
            if mnemonic in ('xor', 'xorps') and same and not partial:
                registers[target] = ('constant', 0)
                registers['flags'] = ('computed', instruction.address, 'flags')
                return
            if mnemonic in ('add', 'sub') and operands[1].type == capstone.CS_OP_IMM and operands[0].size == 8:
                registers[target] = offset_term(self.register(state, instruction, operands[0].reg),
                                                operands[1].imm if mnemonic == 'add' else -operands[1].imm)
                registers['flags'] = ('computed', instruction.address, 'flags')
                return
            if mnemonic.startswith('cmov'):
                registers[target] = ('select', mnemonic[4:], registers.get('flags'),
                                     self.value(instruction, operands[1], state),
                                     self.register(state, instruction, operands[0].reg))
                return
        if mnemonic in ('mov', 'movss', 'movaps', 'movups') and operands and operands[0].type == capstone.CS_OP_MEM:
            address = self.address(instruction, operands[0], state)
            if address[0] == 'stack':
                size = operands[0].size
                for slot in [s for s in slots if address[1] - 8 < s < address[1] + size]:
                    del slots[slot]
                if size <= 8:
                    slots[address[1]] = self.value(instruction, operands[1], state)
            return
        _, written = accesses(instruction)
        for register in written:
            registers[register] = ('computed', instruction.address, register)
        if x86.X86_REG_EFLAGS in instruction.regs_access()[1]:
            registers['flags'] = ('computed', instruction.address, 'flags')

    def argument_registers(self, site):
        registers = self.before(site)[0]
        return [registers.get(r, ('entry', r)) for r in INTEGER_ARGUMENTS]

    def stack_parameters(self):
        found = {}
        for instruction, state in self.reached():
            for operand in instruction.operands:
                if operand.type != capstone.CS_OP_MEM:
                    continue
                address = self.address(instruction, operand, state)
                if address[0] == 'stack' and address[1] >= 8:
                    require((address[1] - 8) % 8 == 0 and instruction.mnemonic != 'lea',
                            f'{instruction.address:#x}: an unusual stack argument access')
                    found.setdefault((address[1] - 8) // 8, instruction.address)
        return found

    def stores_through(self, terms):
        found = []
        for instruction, state in self.reached():
            for operand in instruction.operands:
                if operand.type != capstone.CS_OP_MEM or not operand.access & capstone.CS_AC_WRITE:
                    continue
                address = self.address(instruction, operand, state)
                if any(contains(address, term) for term in terms):
                    found.append(instruction.address)
        return found

    def returned_values(self):
        values = set()
        for start, block in self.flow.blocks.items():
            if start in self.entries and block.exit == 'ret':
                values.add(self.before(block.instructions[-1].address)[0].get('rax'))
        return values


def contains(term, wanted):
    return term == wanted or isinstance(term, tuple) and any(contains(part, wanted) for part in term)


def argument(register):
    return 'argument', register


class SignatureProof:
    def __init__(self, image):
        self.image = image
        self.discovery = Discovery(image)
        self.values = {}

    def value_flow(self, start):
        if start not in self.values:
            self.values[start] = ValueFlow(self.discovery.flow(start))
        return self.values[start]

    def direct_calls(self, caller, callee):
        flow = self.discovery.flow(caller)
        return [i.address for i in flow.listing if immediate_target(i) == callee and i.mnemonic == 'call'
                and i.address in flow.reachable_instructions()]

    def one_call(self, caller, callee, what):
        sites = self.direct_calls(caller, callee)
        require(len(sites) == 1, f'{what}: {len(sites)} calls (expected 1)')
        return sites[0]

    def callers(self, routine):
        return sorted({self.image.enclosing(site)[0] for _, site in self.discovery.references(routine)
                       if self.image.enclosing(site)})

    def entry_is_hookable(self, routine):
        flow = self.discovery.flow(routine)
        covered = [i for i in flow.listing if i.address < routine + DETOUR_PATCH_BYTES]
        require(all(self.image.rip_target(i) is None and not i.group(capstone.CS_GRP_JUMP) and
                    not i.group(capstone.CS_GRP_CALL) and not i.group(capstone.CS_GRP_RET) for i in covered),
                f'{routine:#x}: its first {DETOUR_PATCH_BYTES} bytes do not relocate plainly')
        targets = {immediate_target(i) for i in flow.listing if i.group(capstone.CS_GRP_JUMP)}
        require(not any(t is not None and routine < t < routine + DETOUR_PATCH_BYTES for t in targets),
                f'{routine:#x}: a branch lands in its first {DETOUR_PATCH_BYTES} bytes')

    def describe(self, routine):
        self.entry_is_hookable(routine)
        return self.discovery.describe(routine)


def code_constant_functions(image, value):
    probe = re.compile(re.escape(struct.pack('<I', value)), re.S)
    found = set()
    for base, code in image.code_chunks():
        for match in probe.finditer(code):
            span = image.enclosing(base + match.start())
            if span:
                found.add(span)
    return found


def has_immediate(flow, value):
    return any(operand.type == capstone.CS_OP_IMM and operand.imm & 0xffffffff == value
               for instruction in flow.listing for operand in instruction.operands)


def random_constructors(proof):
    found = []
    for start, end in sorted(code_constant_functions(proof.image, RANDOM_SECOND_SEED)):
        if end - start > SMALL_CODE_CONSTANT_LIMIT:
            continue
        flow = proof.discovery.flow(start)
        calls = {immediate_target(i) for i in flow.listing if i.mnemonic == 'call'}
        if len(calls) != 1 or not has_immediate(flow, RANDOM_SECOND_SEED):
            continue
        hash_flow = proof.discovery.flow(calls.pop())
        if has_immediate(hash_flow, RANDOM_FIRST_SEED_FACTOR) and all(has_immediate(hash_flow, f) for f in RANDOM_MIX_FACTORS):
            values = proof.value_flow(start)
            seeded = [i for i, state in values.reached() if i.mnemonic == 'mov' and len(i.operands) == 2 and
                      i.operands[1].type == capstone.CS_OP_REG and values.value(i, i.operands[1], state) == argument('rsi')
                      and i.operands[0].type == capstone.CS_OP_MEM]
            if seeded:
                found.append(start)
    require(found, 'CCrudeRandom: no constructor hashes its seed with the known constants')
    return found


def can_queue(image):
    strings = image.string_table('^' + re.escape(CAN_QUEUE_TEXT) + '$')
    require(len(strings) == 1, f'CanQueue: {len(strings)} copies of its text key (expected 1)')
    sites = image.rip_reference_sites(strings).get(next(iter(strings)), [])
    users = {image.enclosing(s)[0] for s in sites if image.enclosing(s)}
    require(len(users) == 1, f'CanQueue: {len(users)} routines name its text key (expected 1)')
    return users.pop()


def virtual_calls(flow):
    return [(i.address, i.operands[0].mem.disp) for i in flow.listing
            if i.mnemonic in ('call', 'jmp') and i.operands[0].type == capstone.CS_OP_MEM and
            i.operands[0].mem.base not in (0, x86.X86_REG_RIP) and i.operands[0].mem.index == 0]


def can_afford(proof, queue):
    found = []
    for target in sorted({immediate_target(i) for i in proof.discovery.flow(queue).listing if i.mnemonic == 'call'} - {None}):
        span = proof.image.enclosing(target)
        if not span or span[0] != target:
            continue
        flow = proof.discovery.flow(target)
        if has_immediate(flow, FULL_COST) and len(virtual_calls(flow)) == 1:
            found.append(target)
    require(len(found) == 1, f'CanAfford: {len(found)} of CanQueue\'s callees fit (expected 1)')
    return found[0]


def find_best(proof, queue, constructors):
    found = []
    for scorer in proof.callers(queue):
        for candidate in proof.callers(scorer):
            flow = proof.discovery.flow(candidate)
            seeding = [i.address for i in flow.listing if i.mnemonic == 'call' and immediate_target(i) in constructors]
            if not seeding:
                continue
            values = proof.value_flow(candidate)
            if any(values.argument_registers(site)[1] == argument('r9') for site in seeding):
                found.append((candidate, scorer, [s for s in seeding if values.argument_registers(s)[1] == argument('r9')][0]))
    require(len(found) == 1, f'FindBestPosition: {len(found)} routines seed a CCrudeRandom from an argument and score '
                             'through CanQueue (expected 1)')
    return found[0]


def called_only_directly(proof, routine, what):
    taken = proof.discovery.address_taken(routine)
    require(not taken, f'{what}: its address is taken at {taken[:5]}')


def prove_can_afford(proof, afford, queue):
    called_only_directly(proof, afford, 'CanAfford')
    flow = proof.discovery.flow(afford)
    values = proof.value_flow(afford)
    reads = flow.entry_reads()
    require(reads == {'rdi', 'rsi', 'rdx'}, f'CanAfford reads {sorted(reads)} at its entry (expected rdi, rsi, rdx)')
    require(not values.stack_parameters(), 'CanAfford reads stack arguments')
    calls = [i for i, _ in values.reached() if i.mnemonic == 'call']
    (module_call, module_slot), = virtual_calls(flow)
    require(calls[-1].address == module_call, 'CanAfford does not end in the resource module\'s own check')
    require(values.returned_values() == {('returned', module_call, 'rax')},
            'CanAfford does not return the resource module\'s answer unchanged')
    costs = [i.address for i in calls if values.argument_registers(i.address)[2] == ('constant', FULL_COST)]
    require(len(costs) == 1, 'CanAfford does not ask for the full cost exactly once')
    sites = proof.discovery.references(afford)
    require(all(proof.discovery.flow_around(s) for _, s in sites), 'CanAfford is called outside every routine')
    result_reads = set()
    for kind, site in sites:
        if kind != 'call':
            continue
        caller = proof.discovery.flow_around(site)
        for outcome, where in caller.result_use(site):
            require(outcome == 'read', f'CanAfford\'s caller at {site:#x} passes its result on')
            result_reads.update((i.mnemonic, i.op_str) for i in caller.listing if i.address == where)
    require(result_reads == {('test', 'al, al')}, f'CanAfford\'s result is read as {sorted(result_reads)} (expected al only)')
    return dict(sysv='bool(const void* type /*rdi*/, const void* country /*rsi*/, void* why /*rdx*/)',
                reads_at_entry=sorted(reads), stack_arguments=0, returns='al, the resource module\'s answer',
                full_cost_call=hex(costs[0]), module_check_call=hex(module_call), module_check_slot=hex(module_slot),
                call_sites=[dict(kind=k, site=hex(s)) for k, s in sites])


def prove_find_best(proof, best, scorer, seeding):
    called_only_directly(proof, best, 'FindBestPosition')
    flow = proof.discovery.flow(best)
    values = proof.value_flow(best)
    reads = flow.entry_reads()
    require(reads == set(INTEGER_ARGUMENTS), f'FindBestPosition reads {sorted(reads)} at its entry (expected all six '
                                             'integer registers and no vector register)')
    stack = values.stack_parameters()
    require(set(stack) == {0}, f'FindBestPosition reads stack arguments {sorted(stack)} (expected only the first)')
    require(values.returned_values() == {argument('rdi')}, 'FindBestPosition does not return its hidden result pointer')
    references = proof.discovery.references(best)
    require(len(references) == 1 and references[0][0] == 'call', f'FindBestPosition: {len(references)} references (expected 1 call)')
    site = references[0][1]
    caller = proof.discovery.flow_around(site)
    may, must = caller.defined_before(site)
    require(must == set(INTEGER_ARGUMENTS) and may == must,
            f'FindBestPosition\'s caller sets {sorted(may)} (expected exactly the six integer registers)')
    listing = caller.listing
    at = next(i for i, ins in enumerate(listing) if ins.address == site)
    setup = []
    for instruction in reversed(listing[:at]):
        if instruction.mnemonic == 'call' or instruction.group(capstone.CS_GRP_JUMP):
            break
        setup.append(instruction)
    pushed = [i for i in setup if i.mnemonic == 'push']
    padding = sum(i.operands[1].imm for i in setup if i.mnemonic == 'sub' and i.op_str.startswith('rsp, '))
    released = listing[at + 1]
    require(len(pushed) == 1 and released.mnemonic == 'add' and released.op_str.startswith('rsp, ') and
            released.operands[1].imm == padding + 8 and padding == 8 and
            not any(i.mnemonic == 'mov' and '[rsp' in i.op_str.split(',')[0] for i in setup),
            'FindBestPosition\'s caller does not pass exactly one stack argument')
    hidden = ValueFlow(caller).argument_registers(site)[0]
    require(hidden[0] in ('stack', 'sum'), 'FindBestPosition\'s caller does not pass a local as the hidden result')
    return dict(sysv='void*(void* result /*rdi, hidden*/, void* minister /*rsi*/, void* type /*rdx*/, void* /*rcx*/, '
                     'void* /*r8*/, uint32 seed /*r9d*/, int64* score /*[rsp+8]*/)',
                reads_at_entry=sorted(reads), stack_arguments=1, returns='rax = the hidden result pointer',
                call_site=hex(site), caller=hex(caller.start), seed_constructor_call=hex(seeding),
                stack_argument_first_read=hex(stack[0]))


def prove_one_question_per_search(proof, best, scorer, queue, afford):
    best_values, score_values = proof.value_flow(best), proof.value_flow(scorer)
    queue_values = proof.value_flow(queue)
    score_site = proof.one_call(best, scorer, 'the search\'s scoring call')
    require([s for _, s in proof.discovery.references(scorer)] == [score_site], 'the scoring routine has other callers')
    score_arguments = best_values.argument_registers(score_site)
    require(score_arguments[1] == argument('rdx'), 'the search does not score its own type argument every time')
    country = score_arguments[3]
    require(country[0] == 'returned', 'the search\'s country is not one call\'s result')
    require(not reaches(proof.discovery.flow(best), score_site, country[1]), 'the search asks for its country again in the loop')
    random_state = score_arguments[5]
    require(random_state[0] == 'stack' and random_state[1] < 0, 'the search\'s random state is not a local of the search')
    queue_site = proof.one_call(scorer, queue, 'the scoring routine\'s CanQueue call')
    queue_arguments = score_values.argument_registers(queue_site)
    require(queue_arguments[0] == argument('rsi') and queue_arguments[1] == argument('rcx'),
            'the scoring routine does not pass its type and country on')
    require(queue_arguments[3] == ('constant', 0) and queue_arguments[4] == ('constant', 0),
            'the scoring routine asks CanQueue for a reason or to skip the cost')
    afford_site = proof.one_call(queue, afford, 'CanQueue\'s CanAfford call')
    afford_arguments = queue_values.argument_registers(afford_site)
    require(afford_arguments[:3] == [argument('rdi'), argument('rsi'), argument('rcx')],
            'CanQueue does not pass its type, country and reason on')
    kept = {best: [argument('rdx'), country], scorer: [argument('rsi'), argument('rcx')],
            queue: [argument('rdi'), argument('rsi')], afford: [argument('rdi'), argument('rsi')]}
    for routine, terms in kept.items():
        stores = proof.value_flow(routine).stores_through(terms)
        require(not stores, f'{routine:#x} writes the type or the country at {[hex(s) for s in stores[:5]]}')
    return dict(type='the search\'s own argument, unchanged at every call',
                country=f'the result of the one call at {country[1]:#x}, before the loop',
                random_state='a local of the search, passed to the scoring routine only',
                scoring_call=hex(score_site), can_queue_call=hex(queue_site), can_afford_call=hex(afford_site),
                stores_through_type_or_country=0)


def reaches(flow, source, target):
    first, _ = flow.block_of(source)
    wanted, _ = flow.block_of(target)
    seen, work = set(), list(first.successors)
    while work:
        address = work.pop()
        if address in seen:
            continue
        seen.add(address)
        work.extend(flow.blocks[address].successors)
    return wanted.start in seen


def direct_closure(image, roots):
    seen, work, calls = set(), list(roots), []
    while work:
        start = work.pop()
        span = image.enclosing(start)
        if start in seen or not span or span[0] != start:
            continue
        seen.add(start)
        for instruction in image.instructions(*span):
            if instruction.mnemonic not in ('call', 'jmp') and not instruction.group(capstone.CS_GRP_JUMP):
                continue
            target = immediate_target(instruction)
            if target is not None:
                if not span[0] <= target < span[1]:
                    work.append(target)
            elif instruction.operands and instruction.operands[0].type == capstone.CS_OP_MEM:
                calls.append((instruction.address, instruction.operands[0].mem.disp))
            else:
                calls.append((instruction.address, None))
    return seen, calls


def stockpile_copies(proof, routine):
    values = proof.value_flow(routine)
    return [values.argument_registers(i.address) for i, _ in values.reached()
            if i.mnemonic == 'call' and proof.image.import_target(immediate_target(i) or 0) == 'memcpy']


def prove_stockpile_is_not_set(proof, scorer, afford, module_slot):
    image = proof.image
    classes = image.classes_named(MODULE_CLASS)
    tables = [v for t in classes for v in image.vtables_by_typeinfo.get(t.address, []) if v.primary]
    require(len(tables) == 1, f'{MODULE_CLASS}: {len(tables)} primary vtables (expected 1)')
    slots = tables[0].slots
    check = slots[module_slot // 8]
    reader_slots = {s for _, s in virtual_calls(proof.discovery.flow(check))}
    require(len(reader_slots) == 1, 'the resource module\'s check does not read the stockpile through one virtual')
    reader_slot, = reader_slots
    reader = slots[reader_slot // 8]
    fields = [('load', offset_term(argument('rdi'), d), 8) for d in range(8, 0x100, 8)]
    read_fields = [f for f in fields if any(contains(copy[1], f) for copy in stockpile_copies(proof, reader))]
    require(len(read_fields) == 1, 'the stockpile reader does not copy from exactly one field')
    field, = read_fields
    writers = {}
    for index, routine in enumerate(slots):
        if isinstance(routine, int) and image.enclosing(routine) and image.enclosing(routine)[0] == routine and \
                any(contains(copy[0], field) and not contains(copy[1], field) for copy in stockpile_copies(proof, routine)):
            writers[8 * index] = routine
    require(len(writers) == 1, f'{MODULE_CLASS}: {len(writers)} virtuals copy into the stockpile (expected 1)')
    (writer_slot, writer), = writers.items()
    closure, calls = direct_closure(image, [scorer])
    require(afford in closure, 'the scoring routine does not reach CanAfford')
    same_slot = [a for a, s in calls if s == writer_slot]
    writer_arguments = proof.discovery.flow(writer).entry_reads()
    passing = [a for a in same_slot if writer_arguments <= (proof.discovery.flow_around(a).defined_before(a) or [set()])[0]]
    require({'rdi', 'rsi'} <= writer_arguments and writer not in closure and not passing,
            f'the scoring routine can reach the stockpile writer directly, at {[hex(a) for a in passing[:5]]}')
    return dict(module_class=MODULE_CLASS, stockpile_field=hex(field[1][2]), reader=hex(reader), reader_slot=hex(reader_slot),
                writer=hex(writer), writer_slot=hex(writer_slot), routines_reached_directly=len(closure),
                indirect_calls_not_followed=len(calls), writer_arguments=sorted(writer_arguments), calls_passing_them_through_the_writer_slot=0,
                other_calls_through_the_same_slot_number=[hex(a) for a in same_slot])


def discover(image):
    proof = SignatureProof(image)
    queue = can_queue(image)
    afford = can_afford(proof, queue)
    constructors = random_constructors(proof)
    best, scorer, seeding = find_best(proof, queue, constructors)
    require(len({best, scorer, queue, afford}) == 4, 'the call chain repeats a routine')
    afford_signature = prove_can_afford(proof, afford, queue)
    best_signature = prove_find_best(proof, best, scorer, seeding)
    validity = prove_one_question_per_search(proof, best, scorer, queue, afford)
    validity['stockpile'] = prove_stockpile_is_not_set(proof, scorer, afford, int(afford_signature['module_check_slot'], 16))
    arguments = REGISTER_ARGUMENTS + best_signature['stack_arguments']
    require(arguments == FORWARDED_ARGUMENTS, f'FindBestPosition takes {arguments} arguments; the hook forwards {FORWARDED_ARGUMENTS}')
    section = dict(can_afford=proof.describe(afford), find_best=proof.describe(best),
                   evidence=dict(call_chain=[hex(r) for r in (best, scorer, queue, afford)],
                                 find_best_call_site=best_signature['call_site'],
                                 can_afford_call_sites=[c['site'] for c in afford_signature['call_sites']],
                                 find_best_arguments=arguments))
    evidence = dict(can_afford=afford_signature, find_best=best_signature, validity=validity,
                    crude_random_constructors=[hex(c) for c in constructors])
    return section, evidence


def fixture_routine(image, routine):
    start, size = int(routine['rva'], 16), routine['size']
    code = image.read(start, size)
    require(len(code) == size and hashlib.sha256(code).hexdigest() == routine['sha256'], f'{start:#x}: bytes differ from the section')
    require(externals(image, code, start) == [(e['kind'], int(e['offset'], 16), int(e['target'], 16)) for e in routine['externals']],
            f'{start:#x}: external references differ from the section')
    records = external_records(image, code, start)
    data = struct.pack('<QI', start, size) + routine['sha256'].encode() + struct.pack('<I', len(records)) + code
    return data + b''.join(struct.pack('<IIIQ', *record) for record in records)


def write_fixture(image, name, data, output):
    output.mkdir(parents=True, exist_ok=True)
    path = output / f'{name}.bin'
    path.write_bytes(data)
    record = dict(executable_sha256=image.sha256, game_launched=False, fixture=path.name,
                  sha256=hashlib.sha256(data).hexdigest(), external_kinds=FIXTURE_KINDS)
    (output / f'{name}_fixture.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    print(f'Wrote {path}; game was not launched')


def fixture(image, section, output):
    data = FIXTURE_MAGIC + b''.join(fixture_routine(image, section[name]) for name in ROUTINE_NAMES)
    write_fixture(image, 'mega_afford_cache_linux', data, output)


def run_tool(name, discover_section, write_section_fixture, summary):
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--expected-sha256', default=LINUX_4_6_2_SHA256)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--section', type=Path)
    parser.add_argument('--fixture', type=Path)
    args = parser.parse_args()
    try:
        image = ElfImage(args.exe, expected_sha256=args.expected_sha256)
    except ValueError as error:
        raise SystemExit(f'{name}: {error}')
    if args.fixture:
        write_section_fixture(image, json.loads(args.fixture.read_text(encoding='utf-8')), args.output)
        return
    section, evidence = discover_section(image)
    report = {'executable_sha256': image.sha256, 'game_launched': False, 'status': 'discovery report, not a manifest',
              name: section, 'evidence': evidence}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    if args.section:
        args.section.parent.mkdir(parents=True, exist_ok=True)
        args.section.write_text(json.dumps(section, indent=2) + '\n', encoding='utf-8')
    print(f'{summary(section, evidence)}; wrote {args.output}')


def summarize(section, evidence):
    return (f'CanAfford {section["can_afford"]["rva"]}, FindBestPosition {section["find_best"]["rva"]} '
            f'(chain {" -> ".join(section["evidence"]["call_chain"])}, {section["evidence"]["find_best_arguments"]} arguments)')


if __name__ == '__main__':
    run_tool('mega_afford_cache', discover, fixture, summarize)
