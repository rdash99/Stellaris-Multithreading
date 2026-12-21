import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

from elf_image import DEFAULT_BINARY, ElfImage
from engine_task_threads_elf import JobSystem, Op, Shape, git_ignored

FEATURE = 'fleet_parallel_grain'
UPDATE_SHIP_PARALLEL_TEXT = 'UpdateShipParallel, created %d random values, last one is %d'
MULTIPLAYER_TRIGGER_CLASS = 'CIsMultiplayerTrigger'
CHUNK_THIRD_OF_SHARE = 1
CHUNK_ONE_ITEM = 3
CHUNK_WHOLE_LOOP = 4
PARTITION_COUNT = 5
RANGE_OFFSETS = dict(context=0, group=8, begin=0xc, end=0x10, tasks=0x14, chunk=0x18, partition=0x1c)
TASK_RANGE_OFFSET = 8
TASK_FIELDS_READ = {0, 0x18, 0x20, 0x28}
FIXTURE_MAGIC = b'SMTFPG01'
FIXTURE_NAME = 'fleet_parallel_grain_linux.bin'
FIXTURE_ROUTINES = ('ship_update', 'range_constructor', 'normal_context', 'default_pool', 'group_count', 'pack_range', 'task_body')
FIXTURE_FACTS = ('range_window', 'range_window_end', 'task_window', 'task_window_end', 'partition_table', 'pool',
                 'group_shift_base', 'normal_group', 'ship_range_body', 'on_main_thread', 'timer_now', 'elapsed', 'game_app')
SITE_BYTES = 16

RANGE_CONSTRUCTOR_SHAPE = '''
push rbp
push r15
push r14
push r13
push r12
push rbx
push rax
mov rbx, r9
mov r12d, r8d
mov r14d, ecx
mov ebp, edx
mov r15d, esi
mov r13, rdi
mov rdi, qword ptr [r9]
test rdi, rdi
je @without_context
mov qword ptr [r13], rdi
mov esi, dword ptr [rbx + 8]
mov dword ptr [r13 + 8], esi
mov dword ptr [r13 + 0xc], r15d
mov dword ptr [r13 + 0x10], ebp
lea rbx, [r13 + 0x14]
jmp @count_tasks
without_context: call @default_pool
mov qword ptr [r13], rax
mov esi, dword ptr [rbx + 8]
mov dword ptr [r13 + 8], esi
mov dword ptr [r13 + 0xc], r15d
mov dword ptr [r13 + 0x10], ebp
lea rbx, [r13 + 0x14]
test rax, rax
je @one_task
mov rdi, rax
count_tasks: call @group_count
mov ecx, eax
add ecx, 1
cmp r12d, -1
je @tasks_known
cmp ecx, r12d
cmovge ecx, r12d
test r12d, r12d
mov eax, 1
cmovle ecx, eax
jmp @tasks_known
one_task: mov ecx, 1
tasks_known: mov dword ptr [rbx], ecx
sub ebp, r15d
mov eax, ebp
cdq
idiv ecx
mov ecx, 1
cmp r14d, @last_partition
ja @chunk_known
mov edx, r14d
lea rsi, [@partition_table]
movsxd rdx, dword ptr [rsi + rdx*4]
add rdx, rsi
jmp rdx
whole_share: test eax, eax
mov ecx, 1
cmovg ecx, eax
jmp @chunk_known
third_of_share: cdqe
imul rax, rax, 0x55555556
mov rcx, rax
shr rcx, 0x3f
shr rax, 0x20
add eax, ecx
jmp @at_least_one
seventh_of_share: cdqe
imul rcx, rax, -0x6db6db6d
shr rcx, 0x20
add eax, ecx
mov ecx, eax
shr ecx, 0x1f
sar eax, 2
add eax, ecx
at_least_one: test eax, eax
mov ecx, 1
cmovg ecx, eax
jmp @chunk_known
whole_loop: mov ecx, 0xffffffff
chunk_known: mov dword ptr [r13 + 0x18], ecx
mov dword ptr [r13 + 0x1c], r14d
add rsp, 8
pop rbx
pop r12
pop r13
pop r14
pop r15
pop rbp
ret
'''

SHIP_RANGE_SHAPE = '''
range_window: call @normal_context
mov qword ptr [rbp - 0x380], rax
mov dword ptr [rbp - 0x378], edx
lea rdi, [rbp - 0x70]
lea r9, [rbp - 0x380]
xor esi, esi
mov edx, ebx
site: mov ecx, @partition
mov r8d, 0xffffffff
call @range_constructor
range_window_end: test r14b, r14b
je @serial_without_tasks
cmp r13d, 1
jne @several_ticks_a_turn
mov eax, dword ptr [rbp - 0x60]
cmp eax, dword ptr [rbp - 0x64]
je @finished
mov ebx, dword ptr [rbp - 0x5c]
call @normal_count
mov r14d, eax
add r14d, 1
cmp r14d, ebx
cmovge r14d, ebx
cmp r14d, 1
jne @spread
'''

SHIP_TASK_SHAPE = '''
task_window: mov eax, dword ptr [rbp - 0x64]
mov dword ptr [rbp - 0xc8], eax
movups xmm0, xmmword ptr [rbp - 0x70]
movups xmmword ptr [rbp - 0xc0], xmm0
movups xmm0, xmmword ptr [rbp - 0x60]
movups xmmword ptr [rbp - 0xb0], xmm0
lea rax, [rbp - 0x98]
mov qword ptr [rbp - 0xa0], rax
task_window_end: lea rax, [@task_list_class]
'''

TASK_POINTER_SHAPE = '''
mov rbx, qword ptr [rbp - 0x70]
lea rax, [rbp - 0xc8]
mov qword ptr [rbp - 0x80], rax
'''

TASK_QUEUE_SHAPE = '''
lea rsi, [rbp - 0x80]
lea r8, [rbp - 0x220]
mov edx, r14d
call @task_queue
'''

TICKS_LOAD_SHAPE = '''
mov r13d, dword ptr [@ticks_per_turn]
'''

TASK_BODY_OPENING_SHAPE = '''
push rbp
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x18
mov r15, qword ptr [rdi]
mov r13d, dword ptr [r15 + 0x18]
mov ebp, dword ptr [r15 + 0x20]
call @on_main_thread
mov ebx, ebp
lock xadd dword ptr [r15], ebx
cmp ebx, r13d
jge @claimed_all
'''

TASK_BODY_CHUNK_SHAPE = '''
lea r12d, [rbx + rbp]
cmp r13d, r12d
mov ebp, r12d
cmovl ebp, r13d
call @timer_now
mov r14, rax
mov rax, qword ptr [rsp + 8]
mov r15, qword ptr [rax + 0x28]
mov edi, ebx
mov esi, ebp
call @pack_range
mov rdx, rax
shr rdx, 0x20
mov rdi, r15
mov r15, qword ptr [rsp + 8]
mov esi, eax
call @ship_range_body
call @timer_now
mov rdi, r14
mov rbp, qword ptr [rsp + 0x10]
mov rsi, rax
call @elapsed
cmp r13d, r12d
jle @claimed_all
'''

GAME_APP_SHAPE = '''
lea rax, [@game_app]
mov rbx, qword ptr [rax]
test rbx, rbx
'''

PACK_RANGE_SHAPE = '''
shl rsi, 0x20
mov eax, edi
or rax, rsi
ret
'''

NORMAL_CONTEXT_SHAPE = '''
mov rax, qword ptr [@pool]
mov edx, @normal_group
ret
'''

DEFAULT_POOL_SHAPE = '''
mov rax, qword ptr [@pool]
ret
'''

GROUP_COUNT_SHAPE = '''
mov eax, esi
mov ecx, 2
sub rcx, rax
cmp esi, 3
mov eax, 1
cmovb rax, rcx
lea rax, [rax + rax*2]
shl rax, 8
mov eax, dword ptr [rdi + rax + @group_shift_base]
ret
'''

MULTIPLAYER_TRIGGER_SHAPE = '''
push rbx
mov rbx, rdi
lea rax, [@session]
mov rdi, qword ptr [rax]
test rdi, rdi
je @no_session
call @flag_getter
movzx eax, al
jmp @compare
no_session: xor eax, eax
compare: movzx ecx, byte ptr [rbx + @expected_offset]
cmp eax, ecx
sete al
pop rbx
ret
'''

FLAG_GETTER_SHAPE = '''
mov al, byte ptr [rdi + @flag_offset]
ret
'''


class FleetGrain(JobSystem):
    def fail(self, reason):
        raise SystemExit(f'{FEATURE} ({self.build}): {reason}')

    def prove_partitions(self, constructor):
        facts = self.whole(constructor, Shape('the parallel range constructor', RANGE_CONSTRUCTOR_SHAPE))
        if facts['last_partition'] != PARTITION_COUNT - 1:
            self.fail(f'the range constructor knows {facts["last_partition"] + 1} partitions (expected {PARTITION_COUNT})')
        table = facts['partition_table']
        cases = [table + offset for offset in struct.unpack(f'<{PARTITION_COUNT}i', self.image.read(table, 4 * PARTITION_COUNT))]
        expected = [facts[name] for name in ('whole_share', 'third_of_share', 'seventh_of_share', 'chunk_known', 'whole_loop')]
        if cases != expected:
            self.fail('the partition table does not lead to share, share / 3, share / 7, one item and the whole loop')
        if self.image.segment_of(table).flags & 2:
            self.fail('the partition table is writable')
        self.note(f'the range constructor {constructor:#x} takes the partition in ecx: 0 share, 1 share / 3, 2 share / 7, '
                  '3 one item, 4 the whole loop')
        return facts

    def partition_users(self, constructor):
        users = {}
        for _, site in self.image.branch_sites([constructor])[constructor]:
            listing, index = self.ops_containing(site)
            if index is None:
                self.fail(f'{site:#x}: a call of the range constructor is not an instruction')
            for op in reversed(listing[max(0, index - 12):index]):
                if op.branch_target() is not None:
                    break
                if found := re.fullmatch(r'mov ecx, (\d+)', op.text):
                    users.setdefault(int(found.group(1)), []).append(site)
                    break
        return users

    def prove_task_body(self, ship_update, bindings):
        listing = self.ops(ship_update)
        self.window(ship_update, Shape('the ship task pointer', TASK_POINTER_SHAPE))
        queues = {found['task_queue'] for _, found in Shape('the ship task queue', TASK_QUEUE_SHAPE).windows(listing)}
        queue = self.one(queues, 'the routine that queues the ship tasks')
        opening = Shape('the ship task body opening', TASK_BODY_OPENING_SHAPE)
        named = {int(m.group(1), 16) for op in self.ops(queue) if (m := re.fullmatch(r'lea rax, \[(0x[0-9a-f]+)\]', op.text))}
        bodies = [a for a in named if self.image.is_code(a) and opening.match(self.ops(a)) is not None]
        body = self.one(bodies, 'the ship task body')
        facts = self.prefix(body, opening)
        facts.update(self.window(body, Shape('the ship task chunk', TASK_BODY_CHUNK_SHAPE))[1])
        facts.update(self.window(body, Shape('the ship task application', GAME_APP_SHAPE))[1])
        fields = {int(m.group(1) or '0', 0) for op in self.ops(body)
                  for m in re.finditer(r'\[r15(?: \+ (0x[0-9a-f]+|\d+))?\]', op.text)}
        if not fields <= TASK_FIELDS_READ or TASK_RANGE_OFFSET + RANGE_OFFSETS['chunk'] not in fields:
            self.fail(f'the ship task body reads the task fields {sorted(map(hex, fields))}')
        partition_slots = ('[rbp - 0x54]', '[rbp - 0xa4]')
        if any(slot in op.text for op in listing for slot in partition_slots):
            self.fail('UpdateShipParallel reads the partition of its range')
        if any('+ 0x24]' in op.text for op in self.ops(queue)):
            self.fail('the task queueing routine may read the partition')
        self.whole(facts['pack_range'], Shape('the range packer', PACK_RANGE_SHAPE))
        if facts['ship_range_body'] not in {op.branch_target() for op in listing}:
            self.fail('the serial and the parallel path run different ship range bodies')
        self.note(f'the ship task body {body:#x} claims task+0x20 items at a time (the range chunk); nothing reads the partition')
        bindings.update(facts, task_body=body)

    def multiplayer_guard(self):
        trigger = self.one(self.image.classes_named(MULTIPLAYER_TRIGGER_CLASS), MULTIPLAYER_TRIGGER_CLASS)
        vtable = self.one([v for v in self.image.vtables_by_typeinfo[trigger.address] if v.primary],
                          f'primary vtable of {MULTIPLAYER_TRIGGER_CLASS}')
        shape = Shape('the is_multiplayer evaluator', MULTIPLAYER_TRIGGER_SHAPE)
        slots = {slot for slot in vtable.slots if isinstance(slot, int) and self.image.enclosing(slot) and
                 len(self.ops(slot)) == len(shape) and shape.match(self.ops(slot)) is not None}
        evaluator = self.one(slots, 'the is_multiplayer evaluator')
        facts = self.whole(evaluator, shape)
        flag = self.whole(facts['flag_getter'], Shape('the multiplayer flag getter', FLAG_GETTER_SHAPE))['flag_offset']
        guard = dict(self.record('multiplayer_flag', *self.routine(evaluator, 'the is_multiplayer evaluator')))
        guard.update(global_rva=hex(facts['session']), flag_offset=hex(flag),
                     flag_getter=self.record('flag_getter', *self.routine(facts['flag_getter'], 'the flag getter')))
        self.note(f'the is_multiplayer evaluator {evaluator:#x} loads {facts["session"]:#x} and calls the getter of byte '
                  f'+{flag:#x}: one rip and one call external')
        return guard

    def discover(self):
        ship_update = self.one(self.lea_routines(UPDATE_SHIP_PARALLEL_TEXT), 'UpdateShipParallel')
        listing = self.ops(ship_update)
        _, facts = self.window(ship_update, Shape('the ship range', SHIP_RANGE_SHAPE))
        _, facts = self.window(ship_update, Shape('the ship task', SHIP_TASK_SHAPE), facts)
        _, ticks = self.window(ship_update, Shape('the ticks per turn', TICKS_LOAD_SHAPE))
        if facts['spread'] >= facts['task_window'] or facts['partition'] != CHUNK_THIRD_OF_SHARE:
            self.fail('the ship range does not ask for a third of a share per chunk')
        if struct.unpack('<i', self.image.read(ticks['ticks_per_turn'], 4))[0] != 1:
            self.fail('the ticks per turn do not start at 1')
        constructor = facts['range_constructor']
        partitions = self.prove_partitions(constructor)
        facts.update({k: v for k, v in partitions.items() if k in ('partition_table', 'group_count', 'default_pool')})
        facts.update(self.whole(facts['normal_context'], Shape('the normal context', NORMAL_CONTEXT_SHAPE)))
        if self.whole(facts['default_pool'], Shape('the default pool', DEFAULT_POOL_SHAPE))['pool'] != facts['pool']:
            self.fail('the default pool and the normal context name different pools')
        facts.update(self.whole(facts['group_count'], Shape('the group count', GROUP_COUNT_SHAPE)))
        self.prove_task_body(ship_update, facts)
        users = self.partition_users(constructor)
        one_item_users = users.get(CHUNK_ONE_ITEM, [])
        if not one_item_users:
            self.fail('no engine loop asks for one item per chunk')
        other_ranges = [s for s in users[CHUNK_THIRD_OF_SHARE] if self.image.enclosing(s)[0] == ship_update]
        if len(other_ranges) != 2:
            self.fail(f'UpdateShipParallel builds {len(other_ranges)} ranges (expected 2)')
        self.note(f'{len(one_item_users)} loops of the engine already ask for one item per chunk')
        self.note(f'the second range (call {max(other_ranges):#x}) serves several ticks a turn; '
                  'its Windows counterpart is not patched either')
        site = facts['site']
        index = next(i for i, op in enumerate(listing) if op.address == site)
        original = self.image.read(site, listing[index + 1].address - site)
        patched = b'\xb9' + struct.pack('<I', CHUNK_ONE_ITEM)
        if original != b'\xb9' + struct.pack('<I', CHUNK_THIRD_OF_SHARE):
            self.fail(f'{site:#x}: the partition is not loaded by mov ecx, imm32')
        replacement = [Op(i).text for i in self.image.cs.disasm(patched, site)]
        if replacement != [f'mov ecx, {CHUNK_ONE_ITEM}']:
            self.fail('the patched bytes are not mov ecx, 3')
        if {op.branch_target() for op in listing} & set(range(site, site + len(original))):
            self.fail(f'{site:#x}: a branch lands in the patched instruction')
        self.note('the patch changes the immediate of one instruction: same length, same register, no flag')
        self.facts = facts
        routine = self.record('ship_update', *self.routine(ship_update, 'UpdateShipParallel'))
        for name in FIXTURE_ROUTINES[1:]:
            self.record(name, *self.routine(facts[name], name))
        return [dict(name='fleet_parallel_grain1', feature=FEATURE, site=hex(site), original=original.hex(),
                     patched=patched.hex(), routine=routine)]


def fixture_bytes(image, search, section):
    data = bytearray(FIXTURE_MAGIC)
    for name in FIXTURE_ROUTINES:
        record = search.records[name]
        rva, size = int(record['rva'], 16), record['size']
        data += struct.pack('<QI', rva, size) + record['sha256'].encode() + image.read(rva, size)
    for fact in FIXTURE_FACTS:
        data += struct.pack('<Q', search.facts[fact])
    data += image.read(search.facts['partition_table'], 4 * PARTITION_COUNT)
    patch, = section
    original, patched = bytes.fromhex(patch['original']), bytes.fromhex(patch['patched'])
    data += struct.pack('<QI', int(patch['site'], 16), len(original))
    data += original.ljust(SITE_BYTES, b'\0') + patched.ljust(SITE_BYTES, b'\0')
    return bytes(data)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(f'  wrote {path}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--section', type=Path)
    parser.add_argument('--guard', type=Path)
    parser.add_argument('--fixture', type=Path)
    args = parser.parse_args()
    digest = hashlib.sha256(args.exe.read_bytes()).hexdigest()
    image = ElfImage(args.exe, expected_sha256=digest)
    search = FleetGrain(image, digest[:8])
    section = search.discover()
    guard = search.multiplayer_guard()
    patch, = section
    routine = patch['routine']
    print(f'{FEATURE} ({digest[:8]}): UpdateShipParallel {routine["rva"]} ({routine["size"]} bytes, sha256 {routine["sha256"]})')
    for finding in search.findings:
        print(f'  - {finding}')
    print(f'  patch {patch["site"]}: {patch["original"]} -> {patch["patched"]}')
    if args.section:
        write_json(args.section, section)
    if args.guard:
        write_json(args.guard, guard)
    if args.fixture:
        target = args.fixture / FIXTURE_NAME
        if not git_ignored(target):
            raise SystemExit(f'{FEATURE}: {target} is not git-ignored; engine bytes stay out of the repository')
        data = fixture_bytes(image, search, section)
        args.fixture.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        print(f'  wrote {target} ({len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}); game was not launched')


if __name__ == '__main__':
    main()
