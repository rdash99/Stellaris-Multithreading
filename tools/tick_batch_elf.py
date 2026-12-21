import re
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
from define_tuning_elf import RipReferences, registrations
from mega_afford_cache_elf import (SignatureProof, argument, called_only_directly, contains, fixture_routine, offset_term,
                                   run_tool, write_fixture)
from render_cap_elf import canonical, immediate_target

DEFINE_SECTION, DEFINE_KEY = 'NGameplay', 'NUM_COMMANDS_PER_TURN'
BATCH_LIMIT = 10
DAY_TICKS = 10
IDLER_CLASS = 'CInGameIdler'
MULTIPLAYER_TRIGGER_CLASS = 'CIsMultiplayerTrigger'
COUNTRY_AI_CLASS = 'CCountryAI'
TICK_OF_THE_DAY = ('imul', 'mov', 'shr', 'sar', 'add', 'add', 'lea', 'sub', 'jne')
DIVISION_FACTOR = 0x66666667
MAXIMUM_SPEEDS = 16
FIXTURE_MAGIC = b'SMTTBL01'
ROUTINE_NAMES = ('check_tick', 'turn_tick')
FIXTURE_LAYOUT = ('game_state_global_rva', 'state_tick_offset', 'idler_speed_offset', 'idler_multiplayer_offset',
                  'turn_times_rva', 'speed_count', 'commands_per_turn_rva', 'ticks_per_turn_rva', 'ai_tick', 'day_ticks')
IDLER = argument('rdi')


def fail(message):
    raise SystemExit(f'tick_batch_elf: {message}')


def require(condition, message):
    if not condition:
        fail(message)


def single(found, what):
    require(len(found) == 1, f'{what}: {len(found)} (expected 1)')
    return next(iter(found))


def loaded(term, displacement, size):
    return 'load', offset_term(term, displacement), size


def field_of(term, base, size):
    if term[0] == 'load' and term[2] == size:
        address = term[1]
        if address == base:
            return 0
        if address[0] == 'sum' and address[1] == base:
            return address[2]
    return None


def define_global(image):
    rows = [r for r in registrations(image)[0] if (r.section, r.key) == (DEFINE_SECTION, DEFINE_KEY)]
    return single(rows, f'{DEFINE_SECTION}.{DEFINE_KEY} registrations')


def define_users(image, row):
    instructions, outside = RipReferences(image).instructions_referencing(row.global_rva)
    require(not outside, f'the define is named outside every routine, at {[hex(a) for a in outside]}')
    require(row.global_rva not in set(image.relative_relocations.values()), 'a table holds the define\'s address')
    users = {}
    for instruction in instructions:
        users.setdefault(image.enclosing(instruction.address)[0], []).append(instruction)
    require(len(users.pop(row.thunk, [])) == 1, 'the define\'s registration does not name it once')
    tick = single(users, 'routines that name the define besides its registration')
    require(len(users[tick]) == 1, 'CheckTick names the define more than once')
    return tick


def batch_computation(proof, tick, define):
    values = proof.value_flow(tick)
    commands = loaded(('global', define), 0, 4)
    reads = [i.address for i, state in values.reached() for o in i.operands if o.type == capstone.CS_OP_MEM
             and i.mnemonic != 'lea' and values.address(i, o, state) == ('global', define)]
    writes = [i.address for i, state in values.reached() for o in i.operands if o.type == capstone.CS_OP_MEM
              and o.access & capstone.CS_AC_WRITE and values.address(i, o, state) == ('global', define)]
    require(len(reads) == 1 and not writes, f'CheckTick reads the define {len(reads)} times and writes it {len(writes)} times')
    limit = ('constant', BATCH_LIMIT)
    limited = ('select', 'l', ('compared', commands, limit), commands, limit)
    found = set()
    for instruction, state in values.reached():
        if instruction.mnemonic != 'mov' or instruction.operands[0].type != capstone.CS_OP_MEM:
            continue
        value = values.value(instruction, instruction.operands[1], state)
        if value[0] == 'select' and contains(value, commands):
            per_turn = value[3]
            require(per_turn[0] == 'load' and per_turn[1][0] == 'global' and per_turn[2] == 4 and
                    value == ('select', 'ge', ('compared', per_turn, limited), per_turn, limited),
                    'the batch size is not max(min(define, 10), ticks per turn)')
            found.add((instruction.address, per_turn[1][1]))
    stored, per_turn = single(found, 'batch computations in CheckTick')
    return reads[0], stored, per_turn


def turn_time_table(proof, tick):
    values = proof.value_flow(tick)
    found = set()
    for instruction, state in values.reached():
        if instruction.mnemonic != 'movss' or instruction.operands[1].type != capstone.CS_OP_MEM:
            continue
        address = values.address(instruction, instruction.operands[1], state)
        if address[0] == 'indexed' and address[3] == 4 and address[1][0] == 'global':
            speed = field_of(address[2], IDLER, 4)
            require(speed is not None, 'the turn times are not indexed by a field of the idler')
            found.add((address[1][1], speed))
    table, speed = single(found, 'turn-time tables in CheckTick')
    segment = proof.image.segment_of(table)
    require(segment is not None and not segment.flags & 2, 'the turn-time table is writable')
    times = []
    while not times or times[-1] != 0.0:
        require(len(times) < MAXIMUM_SPEEDS, 'the turn-time table has no zero entry')
        value = struct.unpack('<f', proof.image.read(table + 4 * len(times), 4))[0]
        require(not times or value < times[-1], 'the turn-time table does not decrease')
        times.append(value)
    return table, speed, times


def byte_getter(proof, routine):
    span = proof.image.enclosing(routine)
    if not span or span[0] != routine or span[1] - span[0] > 16:
        return None
    listing = list(proof.image.instructions(*span))
    if [i.mnemonic for i in listing] not in (['mov', 'ret'], ['movzx', 'ret']):
        return None
    read = re.fullmatch(r'(?:al|eax), byte ptr \[rdi \+ (0x[0-9a-f]+)\]', listing[0].op_str)
    return int(read[1], 16) if read else None


def multiplayer_field(proof, tick):
    image = proof.image
    values = proof.value_flow(tick)
    getters = {}
    for instruction, _ in values.reached():
        if instruction.mnemonic == 'call' and immediate_target(instruction) is not None and \
                values.argument_registers(instruction.address)[0] == IDLER:
            field = byte_getter(proof, immediate_target(instruction))
            if field is not None:
                getters.setdefault(immediate_target(instruction), (field, []))[1].append(instruction.address)
    getter = single(getters, 'byte getters CheckTick calls on its idler')
    field, sites = getters[getter]
    for site in sites:
        after = [i for i in proof.discovery.flow(tick).listing if i.address > site][:1]
        require(after[0].mnemonic == 'test' and after[0].op_str == 'al, al', 'the multiplayer byte is not tested')
    tables = [v for t in image.classes_named(MULTIPLAYER_TRIGGER_CLASS) for v in image.vtables_by_typeinfo.get(t.address, [])]
    table = single([v for v in tables if v.primary], f'{MULTIPLAYER_TRIGGER_CLASS} vtables')
    evaluators = []
    for slot, routine in enumerate(table.slots):
        if not isinstance(routine, int) or not proof.direct_calls(routine, getter):
            continue
        site = proof.one_call(routine, getter, 'the multiplayer trigger\'s getter call')
        receiver = proof.value_flow(routine).argument_registers(site)[0]
        require(receiver[0] == 'load' and receiver[1][0] == 'global', 'the multiplayer trigger does not ask a global idler')
        evaluators.append((slot, routine, receiver[1][1]))
    slot, evaluator, idler_global = single(evaluators, f'{MULTIPLAYER_TRIGGER_CLASS} virtuals that call the getter')
    return field, dict(getter=hex(getter), check_tick_sites=[hex(s) for s in sites], trigger_class=MULTIPLAYER_TRIGGER_CLASS,
                       trigger_evaluation=hex(evaluator), trigger_slot=slot, idler_global=hex(idler_global))


def running_total(proof, routine):
    span = proof.image.enclosing(routine)
    if not span or span[0] != routine or span[1] - span[0] > 24:
        return None
    listing = list(proof.image.instructions(*span))
    text = [f'{i.mnemonic} {i.op_str}'.strip() for i in listing]
    if len(text) != 5 or text[1:3] != ['lea eax, [rax + rax*4]', 'add eax, eax'] or text[4] != 'ret':
        return None
    day = re.fullmatch(r'mov eax, dword ptr \[rdi \+ (\w+)\]', text[0])
    tick = re.fullmatch(r'add eax, dword ptr \[rdi \+ (\w+)\]', text[3])
    return (int(day[1], 0), int(tick[1], 0)) if day and tick else None


def game_state_and_tick(proof, tick):
    values = proof.value_flow(tick)
    found = set()
    for instruction, _ in values.reached():
        if instruction.mnemonic != 'call' or immediate_target(instruction) is None:
            continue
        fields = running_total(proof, immediate_target(instruction))
        if fields:
            receiver = values.argument_registers(instruction.address)[0]
            receiver_is_global = receiver[0] == 'load' and receiver[1][0] == 'global' and receiver[2] == 8
            merged = [receiver] if receiver_is_global else merged_sources(values, receiver)
            require(merged and all(t[0] == 'load' and t[1][0] == 'global' and t[2] == 8 for t in merged) and
                    len(set(merged)) == 1, 'the ticks played are not asked of one global object')
            found.add((merged[0][1][1], *fields, immediate_target(instruction)))
    state, day, field, total = single(found, 'tick totals CheckTick computes')
    first = proof.discovery.flow(tick).blocks[tick]
    checked = values.before(first.instructions[-1].address)[0]
    require(contains(tuple(checked.values()), loaded(('global', state), 0, 8)), 'CheckTick does not first read the game state')
    return state, field, dict(ticks_played_routine=hex(total), day_offset=hex(day))


def merged_sources(values, term):
    if term[0] != 'merged':
        return [term]
    _, block, key = term
    sources = []
    for start, body in values.flow.blocks.items():
        if start in values.entries and block in body.successors:
            registers, slots = values.entries[start]
            state = dict(registers), dict(slots)
            for instruction in body.instructions:
                values.step(instruction, state)
            source = state[0].get(key) if isinstance(key, str) else state[1].get(key)
            if source is not None and source != term:
                sources.append(source)
    return sources


def references_vtable(image, routine, class_name):
    tables = [v for t in image.classes_named(class_name) for v in image.vtables_by_typeinfo.get(t.address, []) if v.primary]
    table = single(tables, f'{class_name} vtables')
    span = image.enclosing(routine)
    return any(image.rip_target(i) in (table.address, table.address_point) for i in image.instructions(*span))


def turn_tick(proof, tick_field):
    micro, _ = proof.discovery.micro_update()
    found = []
    for routine in proof.callers(micro):
        flow, values = proof.discovery.flow(routine), proof.value_flow(routine)
        counter = offset_term(IDLER, tick_field)
        increments = [i.address for i, state in values.reached() if i.mnemonic in ('add', 'inc') and
                      i.operands[0].type == capstone.CS_OP_MEM and values.address(i, i.operands[0], state) == counter
                      and (i.mnemonic == 'inc' or i.operands[1].imm == 1)]
        if increments:
            found.append((routine, flow, values, counter, increments))
    routine, flow, values, counter, increments = single(found, 'callers of the micro update that count the tick')
    increment = single(increments, 'increments of the tick in HandleTurnTick')
    micro_site = proof.one_call(routine, micro, 'HandleTurnTick\'s micro update call')
    listing = flow.listing
    remainders = []
    for index, first in enumerate(listing[:-len(TICK_OF_THE_DAY)]):
        run = listing[index:index + len(TICK_OF_THE_DAY)]
        if first.mnemonic != 'imul' or not first.op_str.endswith(hex(DIVISION_FACTOR)):
            continue
        shape = [i.mnemonic for i in run]
        dividend = values.value(first, first.operands[1], values.before(first.address))
        if dividend != ('load', counter, 4) or sorted(shape) != sorted(TICK_OF_THE_DAY) or shape[-1] != 'jne':
            continue
        arithmetic = [i.op_str for i in run if i.mnemonic != 'mov']
        if arithmetic[1:6] == ['rcx, 0x3f', 'rax, 0x22', 'eax, ecx', 'eax, eax', 'eax, [rax + rax*4]'] and \
                arithmetic[0].startswith('rax, ') and arithmetic[6].endswith(', eax'):
            subtraction = next(i for i in run if i.mnemonic == 'sub')
            remainders.append((first.address, subtraction, run[-1]))
    first, subtraction, new_day_skip = single(remainders, 'remainders of the tick by 10 in HandleTurnTick')
    require(increment < first, 'the tick is not counted before its remainder is taken')
    remainder = ('computed', subtraction.address, flow_register(subtraction))
    require(any(values.address(i, i.operands[0], state) == counter and i.op_str.endswith(', 0') and
                subtraction.address < i.address < micro_site and i.mnemonic == 'mov'
                for i, state in values.reached() if i.operands and i.operands[0].type == capstone.CS_OP_MEM),
            'HandleTurnTick does not restart the tick at the end of the day')
    comparisons = [(i, i.operands[1].imm) for i, state in values.reached() if i.mnemonic == 'cmp' and
                   i.operands[0].type == capstone.CS_OP_REG and i.operands[1].type == capstone.CS_OP_IMM and
                   values.value(i, i.operands[0], state) == remainder]
    comparison, ai_tick = single(comparisons, 'comparisons of the tick of the day with a constant')
    index = listing.index(comparison)
    skip, called = listing[index + 1], next(i for i in listing[index + 2:] if i.mnemonic == 'call')
    ai = immediate_target(called)
    require(skip.mnemonic == 'jne' and ai is not None and called.address < immediate_target(skip) and
            values.argument_registers(called.address)[0] == IDLER, 'the AI tick\'s branch does not guard one call on the game state')
    creators = [immediate_target(i) for i in image_calls(proof.image, ai) if references_vtable_of_callee(proof.image, i, COUNTRY_AI_CLASS)]
    require(creators, f'the routine the AI tick runs creates no {COUNTRY_AI_CLASS}')
    return routine, ai_tick, dict(increment=hex(increment), remainder=hex(first), new_day_branch=hex(new_day_skip.address),
                                  micro_update=hex(micro), ai_routine=hex(ai), ai_constructor=hex(creators[0]),
                                  ai_tick_comparison=hex(comparison.address))


def flow_register(instruction):
    return canonical(instruction.reg_name(instruction.operands[0].reg))


def image_calls(image, routine):
    span = image.enclosing(routine)
    require(span is not None and span[0] == routine, f'{routine:#x} is not a routine')
    return [i for i in image.instructions(*span) if i.mnemonic == 'call' and immediate_target(i) is not None]


def references_vtable_of_callee(image, call, class_name):
    span = image.enclosing(immediate_target(call))
    return bool(span) and references_vtable(image, span[0], class_name)


def signature(proof, tick):
    called_only_directly(proof, tick, 'CheckTick')
    flow = proof.discovery.flow(tick)
    values = proof.value_flow(tick)
    reads = flow.entry_reads()
    require(reads == {'rdi', 'xmm0'}, f'CheckTick reads {sorted(reads)} at its entry (expected rdi and xmm0)')
    require(not values.stack_parameters(), 'CheckTick reads stack arguments')
    sites = proof.discovery.references(tick)
    uses = {}
    for kind, site in sites:
        require(kind == 'call', f'CheckTick is reached by a jump at {site:#x}')
        caller = proof.discovery.flow_around(site)
        _, must = caller.defined_before(site)
        require({'rdi', 'xmm0'} <= must, f'{site:#x} does not set rdi and xmm0')
        reads_result = [hex(where) for outcome, where in caller.result_use(site) if outcome != 'returned']
        require(not reads_result, f'CheckTick\'s result is read at {reads_result}')
        uses[hex(site)] = hex(caller.start)
    per_frame = {caller.start for _, s in sites for caller in [proof.discovery.flow_around(s)]}
    table = single([v for t in proof.image.classes_named(IDLER_CLASS) for v in proof.image.vtables_by_typeinfo.get(t.address, [])
                    if v.primary], f'{IDLER_CLASS} vtables')
    slots = [i for i, s in enumerate(table.slots) if s in per_frame]
    require(len(slots) == 1, f'{len(slots)} {IDLER_CLASS} virtuals call CheckTick (expected its per-frame one)')
    return dict(sysv='bool(void* idler /*rdi*/, float frame_seconds /*xmm0*/)', reads_at_entry=sorted(reads), stack_arguments=0,
                returns='al only; the rest of rax is not set', call_sites=uses, result_used_by_callers=False,
                idler_vtable=hex(table.address_point), idler_frame_slot=slots[0])


def discover(image):
    proof = SignatureProof(image)
    row = define_global(image)
    tick = define_users(image, row)
    define_read, stored, per_turn = batch_computation(proof, tick, row.global_rva)
    table, speed, times = turn_time_table(proof, tick)
    multiplayer, multiplayer_evidence = multiplayer_field(proof, tick)
    state, tick_field, state_evidence = game_state_and_tick(proof, tick)
    turn, ai_tick, turn_evidence = turn_tick(proof, tick_field)
    require(turn != tick, 'CheckTick and HandleTurnTick are one routine')
    frame = proof.discovery.render_frame()
    hooked = dict(render_cap_render_frame=frame['routine'], render_cap_micro_update=int(turn_evidence['micro_update'], 16))
    require(tick not in hooked.values(), 'render_cap hooks CheckTick too')
    require(frame['ticks'] == per_turn, 'the render-if-due gate reads another ticks-per-turn global')
    section = dict(check_tick=proof.describe(tick), turn_tick=proof.discovery.describe(turn),
                   game_state_global_rva=hex(state), state_tick_offset=hex(tick_field), idler_speed_offset=hex(speed),
                   idler_multiplayer_offset=hex(multiplayer), turn_times_rva=hex(table), speed_count=len(times),
                   commands_per_turn_rva=hex(row.global_rva), ticks_per_turn_rva=hex(per_turn), ai_tick=ai_tick,
                   day_ticks=DAY_TICKS,
                   evidence=dict(batch_computation=hex(define_read), ai_tick_comparison=turn_evidence['ai_tick_comparison'],
                                 turn_times=[round(t, 6) for t in times], define_readers=[hex(tick), 'registration thunk'],
                                 registration_thunk=hex(row.thunk)))
    evidence = dict(signature=signature(proof, tick), batch_size_stored_at=hex(stored), multiplayer=multiplayer_evidence,
                    game_state=state_evidence, turn_tick=turn_evidence,
                    render_cap_hooks={k: hex(v) for k, v in hooked.items()})
    return section, evidence


def fixture(image, section, output):
    layout = [section[key] if isinstance(section[key], int) else int(section[key], 16) for key in FIXTURE_LAYOUT]
    data = FIXTURE_MAGIC + struct.pack(f'<{len(layout)}Q', *layout)
    data += b''.join(fixture_routine(image, section[name]) for name in ROUTINE_NAMES)
    data += image.read(int(section['turn_times_rva'], 16), 4 * section['speed_count'])
    write_fixture(image, 'tick_batch_linux', data, output)


def summarize(section, evidence):
    return (f'CheckTick {section["check_tick"]["rva"]}, HandleTurnTick {section["turn_tick"]["rva"]}; define '
            f'{section["commands_per_turn_rva"]}; state {section["game_state_global_rva"]} tick +{section["state_tick_offset"]}; '
            f'speed +{section["idler_speed_offset"]}, multiplayer +{section["idler_multiplayer_offset"]}')


if __name__ == '__main__':
    run_tool('tick_batch', discover, fixture, summarize)
