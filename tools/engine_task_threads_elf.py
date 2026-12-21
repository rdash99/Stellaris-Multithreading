import argparse
import hashlib
import json
import re
import struct
import subprocess
from collections import deque
from pathlib import Path

import capstone

from elf_image import DEFAULT_BINARY, ElfImage

SECTION = 'engine_task_threads'
NOTE = ('Feature engine_task_threads, native Linux. Discovered by tools/engine_task_threads_elf.py. The publish routine '
        'is inlined into spawn: publish is that span of spawn and publish_site its first instruction. make and '
        'construct are the routines spawn reaches to build the pool; the editor start calls spawn through '
        'editor_wrapper, on a path exclusive with the game start. readers counts the routines that take the normal '
        'count or a normal scheduler from the pool accessors; template_readers the routines that size their tasks as '
        'that count plus one, at most their limit.')
SPAWN_TEXT = 'Spawning %d worker threads'
CONSOLE_TEXT = 'Use Threading.TaskThreadCount [count].'
THREADS_OPTION_TEXT = 'threads='
POOL_NAME_TEXT = 'Task'
EDITOR_SOURCE_SUFFIX = 'pdx_editor/startup.cpp'
TASK_SOURCE_SUFFIX = 'pdx_core/threads/pdx_task.cpp'
HARDWARE_CONCURRENCY = '_ZNSt6thread20hardware_concurrencyEv'
ALIGNED_NEW = '_ZnwmSt11align_val_t'
ALIGNED_DELETE = '_ZdlPvSt11align_val_t'
AT_EXIT = '__cxa_atexit'
UNWIND_RESUME = '_Unwind_Resume'
GROUP_CODES = dict(above=2, normal=1, below=0)
FIXTURE_KINDS = dict(call=0, jump=1, rip=2, gs=3)
FIXTURE_ORDER = ('spawn', 'publish', 'resize', 'make', 'construct')
MINIMUM_READERS = 8
MINIMUM_TEMPLATE_READERS = 4

SPAWN_SHAPE = '''
push r14
push rbx
sub rsp, 0x18
mov ebx, edi
mov dword ptr [rsp + 4], edi
call @core_count
cmp ebx, -1
je @default_count
mov ecx, 4
cmp ebx, 4
jl @clamped
mov ecx, eax
cmp eax, ebx
jge @chosen
clamped: mov dword ptr [rsp + 4], ecx
mov ebx, ecx
jmp @chosen
default_count: add eax, -1
mov dword ptr [rsp + 4], eax
mov ebx, eax
chosen: lea rsi, [@source_path]
lea r14, [rsp + 8]
mov rdi, r14
mov edx, @source_line
mov ecx, @log_category
call @log_context
lea rsi, [@spawning_text]
mov rdi, r14
mov edx, ebx
xor eax, eax
call @log_format
lea rsi, [@pool_name]
lea rdi, [rsp + 8]
lea rcx, [rsp + 4]
mov rdx, rcx
call @make
publish: mov r14, qword ptr [rsp + 8]
mov qword ptr [rsp + 8], 0
mov rbx, qword ptr [@pool]
test rbx, rbx
je @first_publish
mov rdi, rbx
call @destroy
mov esi, @pool_alignment
mov rdi, rbx
call @delete
mov rbx, qword ptr [rsp + 8]
replace_store: mov qword ptr [@pool], r14
test rbx, rbx
je @published
mov rdi, rbx
call @destroy
mov esi, @pool_alignment
mov rdi, rbx
call @delete
jmp @published
first_publish: mov qword ptr [@pool], r14
published: mov al, 1
add rsp, 0x18
pop rbx
pop r14
ret
'''

CORE_COUNT_SHAPE = '''
push rbp
push rbx
sub rsp, @frame
lea rbx, [rsp + 8]
mov rdi, rbx
call @cpu_query_open
mov rdi, rbx
call @cpu_query_read
call @hardware_concurrency
mov ebx, eax
shr ebx, 1
mov eax, dword ptr [rsp + @second_count]
cmp ebx, eax
cmovb ebx, eax
test ebx, ebx
mov ebp, @core_floor
cmove ebx, ebp
lea rdi, [rsp + 8]
call @cpu_query_close
cmp ebx, @core_threshold
cmovb ebx, ebp
mov eax, ebx
add rsp, @frame
pop rbx
pop rbp
ret
'''

MAKE_SHAPE = '''
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x30
mov r12, rcx
mov r13, rdx
mov rbx, rsi
mov r15, rdi
mov edi, @pool_size
mov esi, @pool_alignment
call @aligned_new
mov r14, rax
mov rdi, rsp
mov rsi, rbx
call @name_string
mov edx, dword ptr [r13]
mov ecx, dword ptr [r12]
mov rsi, rsp
mov rdi, r14
call @construct
mov qword ptr [r15], r14
mov rsi, qword ptr [rsp + 0x10]
lea rax, [rsp + 0x20]
cmp rsi, rax
je @name_released
mov rdx, qword ptr [rsp + 0x20]
add rdx, 1
mov rdi, rsp
call @string_free
name_released: mov rax, r15
add rsp, 0x30
pop rbx
pop r12
pop r13
pop r14
pop r15
ret
'''

CONSTRUCT_ENTRY_SHAPE = '''
push rbp
push r15
push r14
push rbx
sub rsp, 0x38
mov ebp, ecx
mov ebx, edx
mov r14, rdi
'''

CONSTRUCT_ADDS_SHAPE = '''
add ebx, -2
test ebx, ebx
jle @normal_done
mov rdi, r14
mov esi, ebx
mov edx, @normal_code
call @add
normal_done: add ebp, -2
test ebp, ebp
jle @below_done
mov rdi, r14
mov esi, ebp
xor edx, edx
call @add
below_done: add rsp, 0x38
'''

CONSTRUCT_BASE_SHAPE = '''
mov rsi, rsp
mov rdi, r14
call @base_init
'''

CONSTRUCT_UNWIND_SHAPE = '''
mov rbx, rax
mov rdi, r14
call @destroy
mov rdi, rbx
call @unwind_resume
'''

RESIZE_SHAPE = '''
push rax
mov eax, edx
mov ecx, 2
sub rcx, rax
cmp edx, 3
mov eax, 1
cmovb rax, rcx
lea rax, [rax + rax*2]
shl rax, @group_shift
mov ecx, dword ptr [rdi + rax + @count_base]
mov eax, ecx
sub eax, esi
jge @not_growing
sub esi, ecx
pop rax
jmp @add
not_growing: test esi, esi
js @done
mov dword ptr [rsp + 4], 0
test edx, edx
je @keep_two
cmp edx, 1
je @keep_two
cmp edx, 2
jne @keep_none
lea esi, [rcx - 1]
mov dword ptr [rsp], esi
mov r8d, 0xffffffff
mov esi, 1
jmp @limits
keep_two: lea esi, [rcx - 2]
mov dword ptr [rsp], esi
mov r8d, 0xfffffffe
mov esi, 2
jmp @limits
keep_none: mov dword ptr [rsp], ecx
xor esi, esi
xor r8d, r8d
limits: add r8d, ecx
cmp ecx, esi
lea rsi, [rsp + 4]
mov rcx, rsp
cmovg rcx, rsi
xor esi, esi
test r8d, r8d
cmovns esi, r8d
cmp eax, esi
cmovle esi, eax
mov ecx, dword ptr [rcx]
cmp eax, ecx
cmovl esi, ecx
call @shrink
done: pop rax
ret
'''

ADD_GROUP_SHAPE = '''
mov r15d, edx
mov r13, rdi
mov eax, edx
mov ecx, 2
sub rcx, rax
cmp edx, 3
mov eax, 1
cmovb rax, rcx
lea rax, [rax + rax*2]
shl rax, @group_shift
lea rdx, [rdi + rax]
add rdx, @lock_offset
'''

ADD_CREATE_SHAPE = '''
mov r12, r13
mov rdi, r13
mov rbp, r14
mov rsi, r14
mov ebx, r15d
mov edx, r15d
mov ecx, 1
call @create
'''

CREATE_COUNT_SHAPE = '''
mov eax, edx
mov esi, 2
sub rsi, rax
cmp edx, 3
mov eax, 1
cmovb rax, rsi
lea %group, [rax + rax*2]
shl %group, @group_shift
mov eax, dword ptr [rdi + %group + @count_base]
mov dword ptr [rsp + @slot_index], eax
'''

CREATE_SLOT_SHAPE = '''
movsxd rax, dword ptr [rsp + @slot_index]
lea %slots, [%pool + %group]
mov rcx, qword ptr [rsp + @worker]
mov qword ptr [rsp + @worker], 0
mov rsi, qword ptr [%slots + rax*8 + @slots_base]
mov qword ptr [%slots + rax*8 + @slots_base], rcx
'''

CREATE_COUNT_RAISE_SHAPE = '''
lea rax, [%pool + %group]
add rax, @count_base
lock add dword ptr [rax], 1
'''

SHRINK_GROUP_SHAPE = '''
mov eax, 2
sub rax, r8
cmp edx, 3
mov esi, 1
cmovb rsi, rax
lea r9, [rsi + rsi*2]
shl r9, @group_shift
lea r12, [rdi + r9]
add r12, @lock_offset
'''

CONSOLE_SETTER_SHAPE = '''
push rbp
push rbx
push rax
mov ebx, esi
mov ebp, edi
call @core_count
call @core_count
mov rdi, qword ptr [@pool]
mov esi, ebp
mov edx, @normal_code
call @resize
mov rdi, qword ptr [@pool]
mov esi, ebx
xor edx, edx
add rsp, 8
pop rbx
pop rbp
jmp @resize
'''

EDITOR_WRAPPER_SHAPE = '''
push rax
mov edi, 0xffffffff
call @spawn
mov al, 1
pop rcx
ret
'''

TEARDOWN_SHAPE = '''
push rbx
mov rbx, qword ptr [@pool]
test rbx, rbx
je @cleared
mov rdi, rbx
call @destroy
mov esi, @pool_alignment
mov rdi, rbx
call @delete
cleared: mov qword ptr [@pool], 0
pop rbx
ret
'''

AT_EXIT_SHAPE = '''
lea rdi, [@destructor]
lea rsi, [@pool]
lea rdx, [@dso_handle]
jmp @at_exit
'''

COUNT_GETTER_SHAPE = '''
mov eax, esi
mov ecx, 2
sub rcx, rax
cmp esi, 3
mov eax, 1
cmovb rax, rcx
lea rax, [rax + rax*2]
shl rax, @group_shift
mov eax, dword ptr [rdi + rax + @count_base]
ret
'''

POOL_ACCESSOR_SHAPE = '''
mov rax, qword ptr [@pool]
ret
'''

NORMAL_SCHEDULER_SHAPE = '''
mov rax, qword ptr [@pool]
mov edx, @normal_code
ret
'''

BELOW_SCHEDULER_SHAPE = '''
mov rax, qword ptr [@pool]
xor edx, edx
ret
'''

NORMAL_COUNT_READER_SHAPE = '''
mov rdi, qword ptr [@pool]
mov esi, @normal_code
jmp @count_getter
'''

STARTUP_CALL_SHAPE = '''
mov edi, dword ptr [@threads_option]
call @spawn
'''

TOKEN = re.compile(r'@(\w+)|%(\w+)')
RIP_OPERAND = re.compile(r'\brip(?: ([+-]) (0x[0-9a-f]+|\d+))?')
LABELLED = re.compile(r'(\w+): (.+)')


class Op:
    __slots__ = ('address', 'size', 'text', 'mnemonic', 'instruction')

    def __init__(self, instruction):
        self.address = instruction.address
        self.size = instruction.size
        self.mnemonic = instruction.mnemonic
        self.instruction = instruction
        written = f'{instruction.mnemonic} {instruction.op_str}'.strip()
        self.text = RIP_OPERAND.sub(lambda m: hex(self.rip_target(m)), written)

    def rip_target(self, match):
        if match.group(1) is None:
            return self.address + self.size
        displacement = int(match.group(2), 0)
        return self.address + self.size + (displacement if match.group(1) == '+' else -displacement)

    @property
    def end(self):
        return self.address + self.size

    def branch_target(self):
        operands = self.instruction.operands
        if (self.mnemonic == 'call' or self.mnemonic.startswith('j')) and operands and \
                operands[0].type == capstone.CS_OP_IMM:
            return operands[0].imm
        return None


def compile_template(text):
    pattern, names, position = '', [], 0
    for token in TOKEN.finditer(text):
        pattern += re.escape(text[position:token.start()])
        if token.group(1):
            pattern += r'(-?(?:0x[0-9a-f]+|\d+))'
            names.append(('number', token.group(1)))
        else:
            pattern += r'([a-z][a-z0-9]*)'
            names.append(('register', token.group(2)))
        position = token.end()
    return re.compile(pattern + re.escape(text[position:]) + r'\Z'), names


def bind(bindings, name, value):
    if bindings.setdefault(name, value) != value:
        return False
    return True


class Shape:
    def __init__(self, name, text):
        self.name = name
        self.lines = []
        for raw in text.strip().splitlines():
            labelled = LABELLED.fullmatch(raw.strip())
            label, body = (labelled.group(1), labelled.group(2)) if labelled else (None, raw.strip())
            self.lines.append((label, *compile_template(body)))

    def __len__(self):
        return len(self.lines)

    def match(self, ops, start=0, bound=None):
        if start < 0 or start + len(self.lines) > len(ops):
            return None
        bindings = dict(bound or {})
        for (label, pattern, names), op in zip(self.lines, ops[start:start + len(self.lines)]):
            if label and not bind(bindings, label, op.address):
                return None
            found = pattern.match(op.text)
            if not found:
                return None
            for (kind, name), value in zip(names, found.groups()):
                if not bind(bindings, name, int(value, 0) if kind == 'number' else value):
                    return None
        return bindings

    def windows(self, ops, bound=None):
        return [(i, found) for i in range(len(ops) - len(self.lines) + 1)
                if (found := self.match(ops, i, bound)) is not None]


def fail(build, reason):
    raise SystemExit(f'{SECTION} ({build}): {reason}')


class JobSystem:
    def __init__(self, image, build):
        self.image = image
        self.build = build
        self.decoded = {}
        self.chunks = list(image.code_chunks())
        self.records = {}
        self.findings = []
        self.reference_cache = {}

    def fail(self, reason):
        fail(self.build, reason)

    def note(self, text):
        self.findings.append(text)

    def routine(self, address, what):
        span = self.image.enclosing(address)
        if span is None or span[0] != address:
            self.fail(f'{what} {address:#x} is not the start of an .eh_frame routine')
        return span

    def ops(self, start):
        if start not in self.decoded:
            span = self.routine(start, 'routine')
            listing = [Op(i) for i in self.image.instructions(*span)]
            if not listing or listing[-1].end != span[1]:
                self.fail(f'{start:#x}: the routine does not decode to its end {span[1]:#x}')
            self.decoded[start] = listing
        return self.decoded[start]

    def ops_containing(self, address):
        span = self.image.enclosing(address)
        if span is None:
            return None, None
        listing = self.ops(span[0])
        for index, op in enumerate(listing):
            if op.address == address:
                return listing, index
        return listing, None

    def whole(self, start, shape):
        listing = self.ops(start)
        if len(listing) != len(shape):
            self.fail(f'{shape.name} at {start:#x}: {len(listing)} instructions, the shape has {len(shape)}')
        found = shape.match(listing)
        if found is None:
            self.fail(f'{shape.name} at {start:#x}: the instructions are not the expected shape '
                      f'(first difference: {self.first_difference(listing, shape)})')
        return found

    def prefix(self, start, shape):
        listing = self.ops(start)
        found = shape.match(listing)
        if found is None:
            self.fail(f'{shape.name} at {start:#x}: the routine does not open with the expected shape '
                      f'(first difference: {self.first_difference(listing, shape)})')
        return found

    def window(self, start, shape, bound=None):
        listing = self.ops(start)
        found = shape.windows(listing, bound)
        if len(found) != 1:
            self.fail(f'{shape.name} in {start:#x}: {len(found)} matches (expected 1)')
        return found[0]

    def first_difference(self, listing, shape):
        bindings = {}
        for (label, pattern, names), op in zip(shape.lines, listing):
            found = pattern.match(op.text)
            if not found or (label and not bind(bindings, label, op.address)):
                return f'{op.address:#x} `{op.text}` against `{pattern.pattern}`'
            for (kind, name), value in zip(names, found.groups()):
                if not bind(bindings, name, int(value, 0) if kind == 'number' else value):
                    return f'{op.address:#x} `{op.text}` binds {name} inconsistently'
        return 'the routine is shorter than the shape' if len(listing) < len(shape) else 'none'

    def string_addresses(self, text):
        needle = text.encode() + b'\0'
        found = []
        for segment in self.image.loads:
            if segment.executable:
                continue
            end = segment.offset + segment.file_size
            at = self.image.data.find(needle, segment.offset, end)
            while at >= 0:
                if at == segment.offset or self.image.data[at - 1] == 0:
                    found.append(segment.address + at - segment.offset)
                at = self.image.data.find(needle, at + 1, end)
        if not found:
            self.fail(f'string not found: {text!r}')
        return found

    def lea_routines(self, text):
        addresses = self.string_addresses(text)
        routines = set()
        for target, sites in self.image.rip_reference_sites(addresses).items():
            for site in sites:
                listing, index = self.ops_containing(site)
                if index is not None and listing[index].text.startswith('lea ') and \
                        f'[{target:#x}]' in listing[index].text:
                    routines.add(listing[0].address)
        return routines

    def one(self, found, what):
        if len(found) != 1:
            self.fail(f'{what}: {len(found)} found (expected 1)')
        return next(iter(found))

    def plt_name(self, address):
        return self.image.plt_stubs.get(address)

    def expect_plt(self, address, symbol, what):
        if self.plt_name(address) != symbol:
            self.fail(f'{what}: {address:#x} is {self.plt_name(address)!r}, not the PLT stub of {symbol}')

    def expect_string(self, address, text, what, suffix=False):
        value = self.image.c_string(address)
        if not (value.endswith(text) if suffix else value == text):
            self.fail(f'{what}: {address:#x} reads {value!r}, not {text!r}')

    def scan(self, pattern):
        for base, code in self.chunks:
            for match in re.finditer(pattern, code, re.S):
                yield base + match.start(), match

    def direct_references(self, target):
        if target not in self.reference_cache:
            self.reference_cache[target] = self.find_direct_references(target)
        return self.reference_cache[target]

    def find_direct_references(self, target):
        found = []
        rel32 = rb'(?=(\xe8|\xe9|\x0f[\x80-\x8f])(....))'
        for site, match in self.scan(rel32):
            length = len(match.group(1)) + 4
            if site + length + struct.unpack('<i', match.group(2))[0] == target:
                found.append(site)
        low, high = target - 0x82, target + 0x80
        for base, code in self.chunks:
            if base <= low and high <= base + len(code):
                for offset in range(low - base, high - base):
                    if code[offset] in (0xeb, *range(0x70, 0x80)):
                        if offset + 2 + struct.unpack('<b', code[offset + 1:offset + 2])[0] + base == target:
                            found.append(base + offset)
        verified, unverified = [], []
        for site in found:
            listing, index = self.ops_containing(site)
            if index is None:
                if listing is None:
                    unverified.append(site)
                continue
            if listing[index].branch_target() == target:
                verified.append((listing[index].mnemonic, site, listing[0].address))
        if unverified:
            self.fail(f'{target:#x}: branch bytes outside every .eh_frame routine at '
                      f'{", ".join(hex(s) for s in unverified)}')
        return verified

    def rip_operand_sites(self, target):
        opcodes = rb'[\x89\x8b\x8d\x39\x3b\x85\x83\xc7\x87\x80\x88\x8a\xc6\xff]'
        pattern = rb'(?=([\x40-\x4f]?)(' + opcodes + rb')([\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(....))'
        trailing = {0x83: 1, 0x80: 1, 0xc6: 1, 0xc7: 4}
        candidates = set()
        for site, match in self.scan(pattern):
            opcode = match.group(2)[0]
            start = site + len(match.group(1)) + 2
            if start + 4 + trailing.get(opcode, 0) + struct.unpack('<i', match.group(4))[0] == target:
                candidates.add(site)
        verified = {}
        for site in sorted(candidates):
            listing, index = self.ops_containing(site)
            if listing is None:
                self.fail(f'{target:#x}: a rip-relative reference outside every .eh_frame routine at {site:#x}')
            if index is not None and f'[{target:#x}]' in listing[index].text:
                verified[site] = (listing[0].address, listing[index])
        return verified

    def address_taken(self, target):
        leas = self.image.rip_reference_sites([target]).get(target, [])
        relocations = [w for w, v in self.image.relative_relocations.items() if v == target]
        return leas, relocations

    def only_called_from(self, target, what, expected_calls):
        references = self.direct_references(target)
        calls = [r for r in references if r[0] == 'call']
        others = [r for r in references if r[0] != 'call']
        leas, relocations = self.address_taken(target)
        if len(calls) != expected_calls or others or leas or relocations:
            self.fail(f'{what} {target:#x}: {len(calls)} direct calls (expected {expected_calls}), '
                      f'{len(others)} jumps, {len(leas)} rip references, {len(relocations)} R_X86_64_RELATIVE '
                      'relocations')
        return calls

    def externals(self, start, end):
        code = self.image.read(start, end - start)
        found, starts, internal, decoded = [], set(), [], 0
        for instruction in self.image.cs.disasm(code, start):
            starts.add(instruction.address)
            decoded += instruction.size
            offset = instruction.address - start
            operands = instruction.operands
            if (instruction.mnemonic == 'call' or instruction.mnemonic.startswith('j')) and operands and \
                    operands[0].type == capstone.CS_OP_IMM:
                target = operands[0].imm
                if start <= target < end:
                    internal.append(target)
                else:
                    found.append(('call' if instruction.mnemonic == 'call' else 'jump', offset, target))
            for operand in operands:
                if operand.type != capstone.CS_OP_MEM:
                    continue
                if operand.mem.base == capstone.x86.X86_REG_RIP:
                    found.append(('rip', offset, instruction.address + instruction.size + operand.mem.disp))
                if operand.mem.segment in (capstone.x86.X86_REG_FS, capstone.x86.X86_REG_GS):
                    self.fail(f'{instruction.address:#x}: a segment-relative operand the fixture format cannot carry')
        if decoded != end - start:
            self.fail(f'{start:#x}: incomplete decode')
        if any(t not in starts for t in internal):
            self.fail(f'{start:#x}: an internal branch into the middle of an instruction')
        return found

    def record(self, name, start, end):
        code = self.image.read(start, end - start)
        self.records[name] = dict(
            rva=hex(start), size=end - start, sha256=hashlib.sha256(code).hexdigest(),
            externals=[dict(kind=k, offset=hex(o), target=hex(t)) for k, o, t in self.externals(start, end)])
        return self.records[name]

    def reachable(self, routine, start_address):
        listing = self.ops(routine)
        index_of = {op.address: i for i, op in enumerate(listing)}
        seen, queue = set(), deque([index_of[start_address]])
        while queue:
            index = queue.popleft()
            if index in seen or index >= len(listing):
                continue
            seen.add(index)
            op = listing[index]
            if op.mnemonic in ('ret', 'ud2', 'int3', 'hlt'):
                continue
            if op.mnemonic.startswith('j'):
                target = op.branch_target()
                if target is None:
                    self.fail(f'{op.address:#x}: an indirect jump in {routine:#x} leaves reachability unknown')
                if target in index_of:
                    queue.append(index_of[target])
                elif listing[0].address <= target < listing[-1].end:
                    self.fail(f'{op.address:#x}: a jump into the middle of an instruction')
                if op.mnemonic == 'jmp':
                    continue
            queue.append(index + 1)
        return {listing[i].address for i in seen}

    def discover(self):
        spawn = self.one(self.lea_routines(SPAWN_TEXT), f'routines naming {SPAWN_TEXT!r}')
        self.prove_spawn(spawn)
        self.prove_core_count()
        self.prove_make()
        self.prove_construct()
        self.prove_callers()
        self.prove_console()
        self.prove_resize()
        self.prove_add_and_create()
        self.prove_pool_global()
        self.prove_passes()
        return self.section()

    def prove_spawn(self, spawn):
        self.spawn = spawn
        found = self.whole(spawn, Shape('spawn', SPAWN_SHAPE))
        self.expect_string(found['spawning_text'], SPAWN_TEXT, 'spawn log text')
        self.expect_string(found['source_path'], TASK_SOURCE_SUFFIX, 'spawn source path', suffix=True)
        self.expect_string(found['pool_name'], POOL_NAME_TEXT, 'pool name')
        self.expect_plt(found['delete'], ALIGNED_DELETE, 'pool delete')
        self.spawn_facts = found
        self.pool = found['pool']
        self.publish_start = found['publish']
        self.publish_end = found['published']
        self.note(f'spawn {spawn:#x}: threads in edi; -1 takes the core count less one, an explicit count below 4 '
                  'becomes 4 and one above the core count becomes the core count; logs the count, builds the pool '
                  f'through make {found["make"]:#x} with that count for the normal and below-normal groups, publishes '
                  f'it into {self.pool:#x} (destroying any older pool) and returns al = 1 on its only path out')

    def prove_core_count(self):
        start = self.spawn_facts['core_count']
        self.routine(start, 'core count')
        found = self.prefix(start, Shape('core count', CORE_COUNT_SHAPE))
        self.expect_plt(found['hardware_concurrency'], HARDWARE_CONCURRENCY, 'core count')
        if found['core_floor'] != 4 or found['core_threshold'] != 5:
            self.fail(f'core count: floor {found["core_floor"]} below {found["core_threshold"]} (expected 4 below 5)')
        self.core_count = start
        self.note(f'core count {start:#x}: the larger of hardware_concurrency()/2 and a system count, 4 when that is '
                  'under 5, so the engine never starts fewer than 3 workers by default')

    def prove_make(self):
        start = self.spawn_facts['make']
        self.routine(start, 'make')
        found = self.prefix(start, Shape('make', MAKE_SHAPE))
        self.expect_plt(found['aligned_new'], ALIGNED_NEW, 'make allocation')
        if found['pool_alignment'] != self.spawn_facts['pool_alignment']:
            self.fail('make: the pool alignment differs from the one spawn deletes with')
        self.make_facts = found
        self.note(f'make {start:#x}: operator new({found["pool_size"]:#x}, align {found["pool_alignment"]:#x}), the '
                  f'name string, construct {found["construct"]:#x}(pool, name, *normal, *below), then stores the pool '
                  'through its first argument, which spawn reads back as the value it publishes')

    def prove_construct(self):
        start = self.make_facts['construct']
        self.routine(start, 'construct')
        entry_shape = Shape('construct entry', CONSTRUCT_ENTRY_SHAPE)
        self.prefix(start, entry_shape)
        entry = len(entry_shape)
        adds_at, adds = self.window(start, Shape('construct adds', CONSTRUCT_ADDS_SHAPE))
        listing = self.ops(start)
        written = set()
        for op in listing[entry:adds_at]:
            written.update(op.instruction.reg_name(r) for r in op.instruction.regs_access()[1])
        if written & {'rbx', 'ebx', 'bx', 'bl', 'rbp', 'ebp', 'bp', 'bpl', 'r14', 'r14d', 'r14w', 'r14b'}:
            self.fail(f'construct: the count or pool registers change before the adds ({sorted(written)})')
        if adds['normal_code'] != GROUP_CODES['normal']:
            self.fail(f'construct: the normal group is added with code {adds["normal_code"]}')
        base_at, base = self.window(start, Shape('construct base', CONSTRUCT_BASE_SHAPE))
        if base_at >= adds_at:
            self.fail('construct: the base initialisation does not precede the adds')
        unwind_at, unwind = self.window(start, Shape('construct unwind', CONSTRUCT_UNWIND_SHAPE))
        self.expect_plt(unwind['unwind_resume'], UNWIND_RESUME, 'construct unwinding')
        if unwind['destroy'] != self.spawn_facts['destroy']:
            self.fail('construct: its unwinding destroys with a routine other than the one spawn destroys with')
        self.construct_facts = dict(add=adds['add'], base_init=base['base_init'])
        self.note(f'construct {start:#x}: base initialisation {base["base_init"]:#x}, then add {adds["add"]:#x}'
                  '(pool, normal - 2, 1) and add(pool, below - 2, 0) when positive; its unwinding destroys with '
                  f'{unwind["destroy"]:#x}, the routine spawn destroys the old pool with')

    def prove_callers(self):
        calls = self.only_called_from(self.spawn, 'spawn', 2)
        startup, editor = None, None
        for _, site, routine in calls:
            listing, index = self.ops_containing(site)
            found = Shape('start-up call', STARTUP_CALL_SHAPE).match(listing, index - 1, dict(spawn=self.spawn))
            if found is not None:
                if startup is not None:
                    self.fail('spawn: two calls look like the start-up call')
                startup = (site, routine, found['threads_option'])
                continue
            wrapper = self.whole(routine, Shape('editor wrapper', EDITOR_WRAPPER_SHAPE))
            if wrapper['spawn'] != self.spawn:
                self.fail('editor wrapper: does not call spawn')
            editor = (site, routine)
        if startup is None or editor is None:
            self.fail('spawn: the callers are not one start-up call and one editor wrapper')
        site, routine, option = startup
        self.startup_site, self.startup_routine, self.threads_option = site, routine, option
        self.prove_threads_option(routine, option, site)
        wrapper_calls = self.only_called_from(editor[1], 'editor wrapper', 1)
        editor_start = wrapper_calls[0][2]
        self.expect_editor(editor_start)
        editor_calls = self.only_called_from(editor_start, 'editor start', 1)
        editor_call_site, editor_call_routine = editor_calls[0][1], editor_calls[0][2]
        if editor_call_routine != routine:
            self.fail('editor start: not called from the routine holding the start-up call')
        after_editor = self.reachable(routine, editor_call_site + 5)
        if site in after_editor:
            self.fail('start-up: the game spawn is reachable after the editor start returns')
        before = self.reachable(routine, routine)
        if site not in before or editor_call_site not in before:
            self.fail('start-up: the spawn call or the editor call is unreachable from the routine entry')
        after_spawn = self.reachable(routine, site + 5)
        self.editor_wrapper, self.editor_site, self.editor_start = editor[1], editor[0], editor_start
        self.note(f'spawn has exactly two direct callers and no other reference (no jumps, no rip references, no '
                  f'R_X86_64_RELATIVE relocations): the start-up {routine:#x} calls it at {site:#x} with edi = the '
                  f'threads= option {option:#x}, and the editor wrapper {editor[1]:#x} calls it with -1 at '
                  f'{editor[0]:#x}; the wrapper is called only by the editor start {editor_start:#x} '
                  f'({EDITOR_SOURCE_SUFFIX}), which is called only at {editor_call_site:#x} in the same start-up, on a '
                  'path from which the game spawn call is unreachable'
                  + ('' if editor_call_site not in after_spawn else
                     '; the editor call is reachable after the game spawn call'))

    def prove_threads_option(self, routine, option, site):
        if self.image.has_relocation(option) or struct.unpack('<i', self.image.read(option, 4))[0] != -1:
            self.fail(f'threads option {option:#x}: its initial value is not -1')
        listing = self.ops(routine)
        option_text = hex(option)
        writes = [i for i, op in enumerate(listing) if f'[{option_text}]' in op.text and
                  op.text.startswith(f'mov dword ptr [{option_text}], ')]
        reads = [op.address for op in listing if f'[{option_text}]' in op.text and
                 not op.text.startswith(f'mov dword ptr [{option_text}], ')]
        if len(writes) != 1 or reads != [site - 6]:
            self.fail(f'threads option: {len(writes)} writes and reads at {[hex(r) for r in reads]} in the start-up')
        texts = self.string_addresses(THREADS_OPTION_TEXT)
        window = listing[max(0, writes[0] - 80):writes[0]]
        if not any(op.text.startswith('lea ') and any(f'[{t:#x}]' in op.text for t in texts) for op in window):
            self.fail(f'threads option: its write is not preceded by the {THREADS_OPTION_TEXT!r} text')
        everywhere = [s for s, (r, _) in self.rip_operand_sites(option).items() if r != routine]
        if everywhere:
            self.fail(f'threads option: referenced outside the start-up at {[hex(s) for s in everywhere]}')

    def expect_editor(self, start):
        listing = self.ops(start)
        for op in listing:
            if op.text.startswith('lea ') and (m := re.search(r'\[(0x[0-9a-f]+)\]', op.text)):
                if self.image.c_string(int(m.group(1), 16)).endswith(EDITOR_SOURCE_SUFFIX):
                    return
        self.fail(f'editor start {start:#x}: does not name {EDITOR_SOURCE_SUFFIX}')

    def prove_console(self):
        console = self.one(self.lea_routines(CONSOLE_TEXT), f'routines naming {CONSOLE_TEXT!r}')
        setters = []
        setter_shape = Shape('console setter', CONSOLE_SETTER_SHAPE)
        for op in self.ops(console):
            target = op.branch_target()
            if op.mnemonic == 'call' and target is not None:
                span = self.image.enclosing(target)
                if span and span[0] == target:
                    found = setter_shape.match(self.ops(target))
                    if found is not None and len(self.ops(target)) == len(setter_shape):
                        setters.append((op.address, target, found))
        if len(setters) != 1:
            self.fail(f'console command {console:#x}: {len(setters)} calls of a pool group setter (expected 1)')
        _, setter, found = setters[0]
        if found['pool'] != self.pool or found['core_count'] != self.core_count:
            self.fail('console setter: another pool global or core count than spawn')
        if found['normal_code'] != GROUP_CODES['normal']:
            self.fail('console setter: the first resize is not for the normal group')
        self.only_called_from(setter, 'console setter', 1)
        self.console, self.console_setter, self.resize = console, setter, found['resize']
        self.note(f'console {console:#x} (Threading.TaskThreadCount) calls setter {setter:#x}, which asks the core '
                  f'count twice, ignores it, and calls resize {self.resize:#x}(pool, count, 1) then (pool, count, 0): '
                  'nothing clamps the count there')

    def prove_resize(self):
        self.routine(self.resize, 'resize')
        found = self.whole(self.resize, Shape('resize', RESIZE_SHAPE))
        stride = 3 << found['group_shift']
        base = found['count_base']
        self.group_stride = stride
        self.count_base = base
        self.count_offsets = {name: base + stride * self.group_index(code) for name, code in GROUP_CODES.items()}
        self.add, self.shrink = found['add'], found['shrink']
        if self.add != self.construct_facts['add']:
            self.fail('resize: it grows through another routine than the one construct adds workers with')
        self.note(f'resize {self.resize:#x}(pool rdi, count esi, group edx): group g selects index 2 - g (1 when g >= 3) '
                  f'of {stride:#x}-byte groups whose count is at {base:#x} + index * {stride:#x}, so above normal (2) '
                  f'{self.count_offsets["above"]:#x}, normal (1) {self.count_offsets["normal"]:#x}, below normal (0) '
                  f'{self.count_offsets["below"]:#x}; growing tail-jumps to add {self.add:#x}(pool, count - current, '
                  f'group), shrinking calls {self.shrink:#x}, keeping at least 2 workers (1 above normal); a negative '
                  'count does nothing')

    @staticmethod
    def group_index(code):
        return 2 - code if 0 <= code < 3 else 1

    def prove_add_and_create(self):
        self.routine(self.add, 'add')
        _, group = self.window(self.add, Shape('add group', ADD_GROUP_SHAPE))
        if 3 << group['group_shift'] != self.group_stride or group['lock_offset'] != self.count_base + 4:
            self.fail('add: another group layout than resize, or its lock is not beside the count')
        _, call = self.window(self.add, Shape('add create', ADD_CREATE_SHAPE))
        self.create = call['create']
        self.routine(self.create, 'create')
        _, counted = self.window(self.create, Shape('create count', CREATE_COUNT_SHAPE))
        _, slot = self.window(self.create, Shape('create slot', CREATE_SLOT_SHAPE),
                              dict(group=counted['group'], slot_index=counted['slot_index']))
        self.window(self.create, Shape('create count raise', CREATE_COUNT_RAISE_SHAPE),
                    dict(group=counted['group'], pool=slot['pool'], count_base=self.count_base))
        if 3 << counted['group_shift'] != self.group_stride or counted['count_base'] != self.count_base:
            self.fail('create: another group layout than resize')
        slots_base = slot['slots_base']
        if not 0 < self.count_base - slots_base <= 0x400 or (self.count_base - slots_base) % 8:
            self.fail('create: the slots do not end at the count')
        self.capacity = (self.count_base - slots_base) // 8
        self.slots_offset = slots_base + self.group_stride * self.group_index(GROUP_CODES['normal'])
        if self.slots_offset + 8 * self.capacity != self.count_offsets['normal']:
            self.fail('create: the normal group slots do not end at its count')
        if not any(op.mnemonic == 'cmp' and f'{self.capacity:#x}' in op.text for op in self.ops(self.create)):
            self.note(f'create {self.create:#x} does not bound the slot index by the capacity {self.capacity}: '
                      'nothing in add or create stops a group at its slot count')
        self.routine(self.shrink, 'shrink')
        _, shrink = self.window(self.shrink, Shape('shrink group', SHRINK_GROUP_SHAPE))
        if 3 << shrink['group_shift'] != self.group_stride or shrink['lock_offset'] != self.count_base + 4:
            self.fail('shrink: another group layout than resize')
        self.note(f'add {self.add:#x} takes the group spin lock at count + 4 and calls create {self.create:#x}, which '
                  f'stores worker n in slot n at {slots_base:#x} + index * {self.group_stride:#x} + 8n and then '
                  f'raises the count with lock add: {self.capacity} slots, normal slots at {self.slots_offset:#x}')

    def prove_pool_global(self):
        sites = self.rip_operand_sites(self.pool)
        stores, loads, addresses = [], [], []
        for site, (routine, op) in sites.items():
            if op.text.startswith('lea '):
                addresses.append((site, routine))
            elif op.text.startswith(f'mov qword ptr [{self.pool:#x}], '):
                stores.append((site, routine, op.text.rsplit(', ', 1)[1]))
            else:
                loads.append((site, routine))
        teardowns = set()
        for site, routine, value in stores:
            if routine == self.spawn:
                if value != 'r14':
                    self.fail(f'pool global: spawn stores {value} at {site:#x}')
                continue
            found = self.whole(routine, Shape('teardown', TEARDOWN_SHAPE))
            if (found['pool'], found['destroy'], found['delete']) != \
                    (self.pool, self.spawn_facts['destroy'], self.spawn_facts['delete']):
                self.fail(f'pool global: the store at {site:#x} is not the reviewed teardown')
            teardowns.add(routine)
        spawn_stores = sorted(s for s, r, _ in stores if r == self.spawn)
        if spawn_stores != sorted([self.spawn_facts['replace_store'], self.spawn_facts['first_publish']]):
            self.fail('pool global: spawn stores it elsewhere than its two publish paths')
        for site, routine in addresses:
            listing, index = self.ops_containing(site)
            found = Shape('at exit', AT_EXIT_SHAPE).match(listing, index - 1)
            if found is None or found['pool'] != self.pool:
                self.fail(f'pool global: its address is taken at {site:#x} other than to register its destructor')
            self.expect_plt(found['at_exit'], AT_EXIT, 'pool global destructor registration')
        self.pool_loads = loads
        self.teardowns = teardowns
        section = next((s for s in self.image.sections.values() if s.address <= self.pool < s.address + s.size), None)
        self.note(f'pool global {self.pool:#x} ({section.name if section else "no section"}): stored by spawn on '
                  f'its two publish paths, cleared (after destroying the pool) by {len(teardowns)} teardown routine(s) '
                  f'{", ".join(hex(t) for t in sorted(teardowns))}, its address taken only to register its '
                  f'destructor with {AT_EXIT}; read at {len(loads)} sites')

    def prove_passes(self):
        accessors = dict(pool=set(), normal_scheduler=set(), below_scheduler=set(), normal_count=set())
        count_getters = set()
        shapes = dict(pool=Shape('pool accessor', POOL_ACCESSOR_SHAPE),
                      normal_scheduler=Shape('normal scheduler', NORMAL_SCHEDULER_SHAPE),
                      below_scheduler=Shape('below scheduler', BELOW_SCHEDULER_SHAPE),
                      normal_count=Shape('normal count reader', NORMAL_COUNT_READER_SHAPE))
        for site, routine in self.pool_loads:
            listing = self.ops(routine)
            for kind, shape in shapes.items():
                if len(listing) == len(shape) and (found := shape.match(listing)) is not None and \
                        found['pool'] == self.pool and found.get('normal_code', GROUP_CODES['normal']) == \
                        GROUP_CODES['normal']:
                    accessors[kind].add(routine)
                    if kind == 'normal_count':
                        count_getters.add(found['count_getter'])
        for kind in ('normal_scheduler', 'normal_count'):
            if len(accessors[kind]) != 1:
                self.fail(f'passes: {len(accessors[kind])} {kind.replace("_", " ")} accessors (expected 1)')
        self.count_getter = self.one(count_getters, 'count getter')
        found = self.whole(self.count_getter, Shape('count getter', COUNT_GETTER_SHAPE))
        if 3 << found['group_shift'] != self.group_stride or found['count_base'] != self.count_base:
            self.fail('count getter: another group layout than resize')
        self.normal_count_reader = next(iter(accessors['normal_count']))
        self.normal_scheduler = next(iter(accessors['normal_scheduler']))
        callers = lambda target: {r for k, _, r in self.direct_references(target) if k == 'call'}
        count_readers = callers(self.normal_count_reader)
        scheduler_users = callers(self.normal_scheduler)
        below_users = set().union(*(callers(r) for r in accessors['below_scheduler'])) if \
            accessors['below_scheduler'] else set()
        sizing = set()
        for target in (self.count_getter, self.normal_count_reader):
            for kind, site, routine in self.direct_references(target):
                if kind != 'call':
                    continue
                listing, index = self.ops_containing(site)
                if self.sizes_from_count(listing, index):
                    sizing.add(routine)
        self.readers = len(count_readers | scheduler_users)
        self.template_readers = len(sizing)
        if self.readers < MINIMUM_READERS:
            self.fail(f'passes: only {self.readers} routines take the normal count or a normal scheduler')
        if self.template_readers < MINIMUM_TEMPLATE_READERS:
            self.fail(f'passes: only {self.template_readers} routines size their tasks as count + 1')
        helpers = sorted(r for r in sizing if r not in count_readers)
        self.note(f'passes: count getter {self.count_getter:#x}(pool, group) reads the same count fields as resize; '
                  f'the normal count reader {self.normal_count_reader:#x} hands it the pool global and group 1, the '
                  f'normal scheduler {self.normal_scheduler:#x} returns (pool global, 1); {len(count_readers)} routines '
                  f'call the normal count reader, {len(scheduler_users)} take a normal scheduler, {len(below_users)} '
                  f'a below-normal one; {len(sizing)} routines make min(count + 1, limit) tasks from a group count '
                  f'({len(helpers)} shared sizing helpers {", ".join(hex(h) for h in helpers)} that take the group '
                  f'from their caller, and {len(sizing) - len(helpers)} callers of the normal count reader)')

    @staticmethod
    def sizes_from_count(listing, index):
        register = 'eax'
        following = listing[index + 1:index + 10]
        for position, op in enumerate(following[:3]):
            copied = re.fullmatch(r'mov (\w+), eax', op.text)
            if copied and position == 0:
                register = copied.group(1)
                continue
            if op.text in (f'add {register}, 1', f'inc {register}'):
                rest = following[position + 1:]
                for later, candidate in enumerate(rest):
                    bounded = re.fullmatch(rf'cmovge {register}, (\w+)', candidate.text)
                    if bounded and any(c.text == f'cmp {register}, {bounded.group(1)}' for c in rest[:later]):
                        return True
                return False
        return False

    def section(self):
        spawn_span = self.routine(self.spawn, 'spawn')
        self.record('spawn', *spawn_span)
        self.record('publish', self.publish_start, self.publish_end)
        self.record('resize', *self.routine(self.resize, 'resize'))
        self.record('make', *self.routine(self.spawn_facts['make'], 'make'))
        self.record('construct', *self.routine(self.make_facts['construct'], 'construct'))
        return dict(
            spawn=self.records['spawn'], publish=self.records['publish'], resize=self.records['resize'],
            add=hex(self.add), shrink=hex(self.shrink), create=hex(self.create), console=hex(self.console),
            startup_site=hex(self.startup_site), publish_site=hex(self.publish_start), pool_global=hex(self.pool),
            normal_group=GROUP_CODES['normal'], count_offset=hex(self.count_offsets['normal']),
            above_count_offset=hex(self.count_offsets['above']), below_count_offset=hex(self.count_offsets['below']),
            slots_offset=hex(self.slots_offset), capacity=self.capacity, readers=self.readers,
            template_readers=self.template_readers, publish_inlined='spawn', make=self.records['make'],
            construct=self.records['construct'], pool_size=hex(self.make_facts['pool_size']),
            core_count=hex(self.core_count), console_setter=hex(self.console_setter),
            count_getter=hex(self.count_getter), normal_count_reader=hex(self.normal_count_reader),
            normal_scheduler=hex(self.normal_scheduler), threads_option=hex(self.threads_option),
            editor_wrapper=hex(self.editor_wrapper), editor_site=hex(self.editor_site))


def strip_notes(value):
    if isinstance(value, dict):
        return {k: strip_notes(v) for k, v in value.items() if k != 'note'}
    if isinstance(value, list):
        return [strip_notes(v) for v in value]
    return value


def fixture_bytes(image, found):
    data = bytearray(b'SMTETT01')
    data += struct.pack('<I', len(FIXTURE_ORDER))
    for name in FIXTURE_ORDER:
        block = found[name]
        rva, size = int(block['rva'], 16), block['size']
        code = image.read(rva, size)
        if hashlib.sha256(code).hexdigest() != block['sha256']:
            raise SystemExit(f'{SECTION}: {name} bytes differ from the discovered hash')
        data += struct.pack('<QI', rva, size) + code + struct.pack('<I', len(block['externals']))
        for external in block['externals']:
            data += struct.pack('<IIQ', FIXTURE_KINDS[external['kind']], int(external['offset'], 16),
                                int(external['target'], 16))
    return bytes(data)


def git_ignored(path):
    result = subprocess.run(['git', 'check-ignore', '-q', str(path)], cwd=Path(__file__).resolve().parent.parent,
                            capture_output=True)
    return result.returncode == 0


def with_section_before_stable(manifest, section):
    rebuilt = {}
    for key, value in manifest.items():
        if key == 'stable' and SECTION not in rebuilt:
            rebuilt[SECTION] = section
        if key != SECTION:
            rebuilt[key] = value
    if SECTION not in rebuilt:
        rebuilt[SECTION] = section
    return rebuilt


def manifest_indent(path):
    lines = path.read_text(encoding='utf-8').splitlines()
    return len(lines[1]) - len(lines[1].lstrip(' ')) if len(lines) > 1 and lines[1].startswith(' ') else 2


def print_report(label, image, system, found):
    print(f'{SECTION}: {label}')
    print(f'  executable sha256 {image.sha256}')
    for finding in system.findings:
        print(f'  - {finding}')
    print(f'  spawn {found["spawn"]["rva"]} ({found["spawn"]["size"]} bytes), publish inlined at '
          f'{found["publish"]["rva"]} ({found["publish"]["size"]} bytes), resize {found["resize"]["rva"]} '
          f'({found["resize"]["size"]} bytes), make {found["make"]["rva"]}, construct {found["construct"]["rva"]}')
    print(f'  add {found["add"]}, shrink {found["shrink"]}, create {found["create"]}, console {found["console"]}, '
          f'startup_site {found["startup_site"]}, publish_site {found["publish_site"]}')
    print(f'  pool_global {found["pool_global"]}, pool_size {found["pool_size"]}, normal_group '
          f'{found["normal_group"]}, counts above {found["above_count_offset"]} normal {found["count_offset"]} below '
          f'{found["below_count_offset"]}, slots {found["slots_offset"]} x {found["capacity"]}')
    print(f'  readers {found["readers"]}, template_readers {found["template_readers"]}; game was not launched')


def main():
    parser = argparse.ArgumentParser(description='Discovers and proves the job-system facts of engine_task_threads '
                                                 'in a native Linux Stellaris executable, statically.')
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--fixture', type=Path)
    args = parser.parse_args()
    if (args.write or args.fixture) and not args.manifest:
        raise SystemExit(f'{SECTION}: --write and --fixture need --manifest')
    digest = hashlib.sha256(args.exe.read_bytes()).hexdigest()
    manifest = json.loads(args.manifest.read_text(encoding='utf-8')) if args.manifest else None
    if manifest is not None and manifest['executable']['sha256'] != digest:
        raise SystemExit(f'{SECTION}: {args.exe} hashes to {digest}, not the manifest executable '
                         f'{manifest["executable"]["sha256"]}')
    label = manifest['build_id'] if manifest else f'{args.exe} ({digest[:8]})'
    try:
        image = ElfImage(args.exe, expected_sha256=digest)
    except ValueError as error:
        raise SystemExit(f'{SECTION} ({label}): {error}')
    system = JobSystem(image, label)
    found = system.discover()
    print_report(label, image, system, found)
    if manifest is not None:
        if args.write:
            entry = manifest['features'][SECTION]
            entry['state'] = 'discovered'
            entry['note'] = 'Linux 4.6.2: discovered and proven by tools/engine_task_threads_elf.py; not yet run.'
            manifest = with_section_before_stable(manifest, dict(note=NOTE, **found))
            args.manifest.write_text(json.dumps(manifest, indent=manifest_indent(args.manifest)) + '\n',
                                     encoding='utf-8', newline='\n')
            print(f'{SECTION}: wrote the section into {args.manifest}')
        elif SECTION in manifest and strip_notes(manifest[SECTION]) != found:
            raise SystemExit(f'{SECTION}: the manifest section differs from the instructions')
    if args.fixture:
        target = args.fixture / 'engine_task_threads.bin'
        if not git_ignored(target):
            raise SystemExit(f'{SECTION}: {target} is not git-ignored; engine bytes stay out of the repository')
        data = fixture_bytes(image, found)
        args.fixture.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        print(f'{SECTION}: wrote {target} ({len(data)} bytes, {len(FIXTURE_ORDER)} routines, sha256 '
              f'{hashlib.sha256(data).hexdigest()}); game was not launched')


if __name__ == '__main__':
    main()
