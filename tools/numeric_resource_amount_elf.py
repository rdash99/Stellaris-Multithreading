import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

from elf_image import DEFAULT_BINARY, ElfImage
from engine_task_threads_elf import JobSystem, Op, Shape, git_ignored
from render_cap_elf import ControlFlow, accesses, is_call

FEATURE = 'numeric_resource_amount'
SECTION = 'numeric_fixes'
UNITS_PER_WHOLE = 100000
DIVISION_MAGIC = 0x29f16b11c6d1e109
MODULE_CLASS = 'CEconomyCountryModule'
NULL_MODULE_CLASS = f'TPdxNullObject<{MODULE_CLASS}>'
FIXTURE_MAGIC = b'SMTNRA01'
FIXTURE_NAME = 'numeric_resource_amount_linux.bin'
FIXTURE_KINDS = dict(call=0, jump=1, rip=2)
FIXTURE_FACTS = ('resource_count', 'memset', 'array_class', 'resource_at', 'has_maximum', 'maximum', 'set_entry',
                 'subtract_from_situation', 'hand_over', 'load_slot', 'store_slot', 'situation_test_slot',
                 'country_offset', 'situation_offset', 'resource_index')
SITE_BYTES = 16

NARROWED_AMOUNT = re.compile(
    rb'\x48\xb9' + re.escape(struct.pack('<Q', DIVISION_MAGIC)) + rb'[\x48\x4c]\x89.\x48\xf7\xe9\x48\x89\xd0'
    rb'\x48\xc1\xe8\x3f\x48\xc1\xea\x0e\x01\xc2\x48\x63\xc2[\x48\x4c]\x69.' +
    re.escape(struct.pack('<I', UNITS_PER_WHOLE)), re.S)

ADD_RESOURCE_SHAPE = '''
push rbp
mov rbp, rsp
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x48
mov r15, rcx
mov r12, rdx
mov r14, rsi
mov qword ptr [rbp - 0x38], rdi
call @resource_count
cdqe
mov rbx, rsp
lea rax, [rax*8 + 0xf]
and rax, 0xfffffffffffffff0
sub rbx, rax
mov rsp, rbx
call @resource_count
mov r13d, eax
test eax, eax
jle @zeroed
mov edx, r13d
shl rdx, 3
mov rdi, rbx
xor esi, esi
call @memset
zeroed: lea rax, [rbp - 0x68]
mov qword ptr [rbp - 0x70], rax
lea rax, [rbp - 0x50]
mov qword ptr [rbp - 0x58], rax
lea rax, [@array_class]
mov qword ptr [rbp - 0x50], rax
mov qword ptr [rbp - 0x48], rbx
mov dword ptr [rbp - 0x40], r13d
mov qword ptr [rbp - 0x68], rbx
mov dword ptr [rbp - 0x60], r13d
mov dword ptr [rbp - 0x5c], r13d
mov rbx, qword ptr [rbp - 0x38]
mov rax, qword ptr [rbx]
lea rsi, [rbp - 0x70]
mov rdi, rbx
xor edx, edx
call qword ptr [rax + @load_slot]
mov r13, qword ptr [rbx + @situation_offset]
mov rax, qword ptr [r13]
mov rdi, r13
call qword ptr [rax + @situation_test_slot]
test al, al
je @stockpile_window
lea rsi, [rbp - 0x70]
mov rdi, r13
mov rdx, r14
mov rcx, r12
call @subtract_from_situation
mov rsi, qword ptr [rbx + @country_offset]
situation_window: movabs rcx, @magic
mov rax, r12
imul rcx
mov rax, rdx
shr rax, 0x3f
situation_site: shr rdx, 0xe
add edx, eax
movsxd rax, edx
situation_multiply: imul rcx, rax, @scale
situation_end: mov rdi, r13
mov rdx, r14
mov r8, r15
call @hand_over
mov rax, qword ptr [rbp - 0x70]
mov r12d, dword ptr [rax + 0xc]
test r12d, r12d
jg @settle
jmp @store
stockpile_window: movabs rcx, @magic
mov rax, r12
imul rcx
mov rax, rdx
shr rax, 0x3f
stockpile_site: shr rdx, 0xe
add edx, eax
movsxd rax, edx
stockpile_multiply: imul rax, rax, @scale
stockpile_end: mov qword ptr [rbp - 0x30], rax
lea rdi, [rbp - 0x70]
lea rdx, [rbp - 0x30]
mov rsi, r14
call @add_entry
mov rax, qword ptr [rbp - 0x70]
mov r12d, dword ptr [rax + 0xc]
test r12d, r12d
jle @store
settle: mov rax, qword ptr [rbp - 0x38]
mov r14, qword ptr [rax + @country_offset]
xor ebx, ebx
jmp @settle_one
nop word ptr cs:[rax + rax]
nop dword ptr [rax]
settle_next: add rbx, 1
cmp r12, rbx
je @store
settle_one: lea rdi, [rbp - 0x70]
mov esi, ebx
call @resource_at
mov r13, rax
mov rax, qword ptr [rbp - 0x70]
mov rax, qword ptr [rax]
mov r15, qword ptr [rax + rbx*8]
mov rdx, r15
test r15, r15
jns @not_negative
xor edx, edx
not_negative: mov qword ptr [rbp - 0x30], rdx
mov rdi, r13
mov rsi, r14
call @has_maximum
test al, al
je @without_maximum
mov rdi, r13
mov rsi, r14
call @maximum
mov qword ptr [rbp - 0x30], rax
cmp rax, r15
je @settle_next
jmp @replace_entry
nop word ptr cs:[rax + rax]
nop
without_maximum: mov rax, qword ptr [rbp - 0x30]
cmp rax, r15
je @settle_next
replace_entry: lea rdi, [rbp - 0x70]
mov rsi, r13
lea rdx, [rbp - 0x30]
call @set_entry
jmp @settle_next
store: mov rdi, qword ptr [rbp - 0x38]
mov rax, qword ptr [rdi]
lea rsi, [rbp - 0x70]
xor edx, edx
call qword ptr [rax + @store_slot]
lea rsp, [rbp - 0x28]
pop rbx
pop r12
pop r13
pop r14
pop r15
pop rbp
ret
'''

ADD_ENTRY_SHAPE = '''
mov rax, qword ptr [rdi]
movsxd rcx, dword ptr [rsi + @resource_index]
mov rax, qword ptr [rax]
mov rdx, qword ptr [rdx]
add qword ptr [rax + rcx*8], rdx
ret
'''

HAND_OVER_OPENING_SHAPE = '''
push rbp
push r15
push r14
push r13
push r12
push rbx
sub rsp, @frame
test rcx, rcx
je @nothing_to_hand_over
'''

NARROWING_SHAPE = '''
shr rdx, 0xe
add edx, eax
movsxd rax, edx
'''

WIDE_SHAPE = '''
sar rdx, 0xe
add rax, rdx
nop
'''
NARROWING_BYTES = bytes.fromhex('48c1ea0e' '01c2' '4863c2')
WIDE_BYTES = bytes.fromhex('48c1fa0e' '4801d0' '6690')


class ResourceAmount(JobSystem):
    def fail(self, reason):
        raise SystemExit(f'{FEATURE} ({self.build}): {reason}')

    def narrowed_amounts(self):
        return [base + found.start() for base, code in self.chunks for found in NARROWED_AMOUNT.finditer(code)]

    def add_resource(self):
        windows = self.narrowed_amounts()
        spans = {self.image.enclosing(w) for w in windows}
        if len(windows) != 2 or len(spans) != 1 or None in spans:
            self.fail(f'{len(windows)} int32-narrowed whole-unit amounts in {len(spans)} routines '
                      '(expected 2 in one routine)')
        start = spans.pop()[0]
        facts = self.whole(start, Shape('AddResource', ADD_RESOURCE_SHAPE))
        if facts['magic'] != DIVISION_MAGIC or facts['scale'] != UNITS_PER_WHOLE:
            self.fail('AddResource does not divide by 100000 and multiply back')
        if sorted(windows) != [facts['situation_window'], facts['stockpile_window']]:
            self.fail('the two narrowed amounts are not the two branches of AddResource')
        if facts['store_slot'] != facts['load_slot'] + 8:
            self.fail('AddResource does not load and store the stockpile through neighbouring virtual slots')
        self.expect_plt(facts['memset'], 'memset', 'AddResource array clearing')
        return start, facts

    def prove_module_class(self, add_resource):
        named = [t for t in self.image.typeinfos.values() if t.demangled == NULL_MODULE_CLASS]
        null_type = self.one(named, NULL_MODULE_CLASS)
        vtable = self.one([v for v in self.image.vtables_by_typeinfo[null_type.address] if v.primary],
                          f'primary vtable of {NULL_MODULE_CLASS}').address_point
        cleared = set()
        for site in self.image.rip_reference_sites([vtable]).get(vtable, []):
            listing, _ = self.ops_containing(site)
            cleared |= {int(m.group(1), 16) for op in listing
                        if (m := re.fullmatch(r'mov qword ptr \[(0x[0-9a-f]+)\], 0', op.text))}
        callers = {self.image.enclosing(site)[0] for _, site in self.image.branch_sites([add_resource])[add_resource]}
        loaded = {}
        for caller in callers:
            for op in self.ops(caller):
                if found := re.fullmatch(r'lea \w+, \[(0x[0-9a-f]+)\]', op.text):
                    loaded.setdefault(int(found.group(1), 16), set()).add(caller)
        null_slots = [slot for slot in cleared if slot in loaded]
        null_slot = self.one(null_slots, f'{NULL_MODULE_CLASS} slot its callers fall back to')
        if loaded[null_slot] != callers:
            self.fail(f'{len(callers - loaded[null_slot])} callers of AddResource do not fall back to the null '
                      f'{MODULE_CLASS}')
        self.note(f'all {len(callers)} calling routines take the module from a country and fall back to the null '
                  f'{MODULE_CLASS} at {null_slot:#x}')

    def prove_wide_consumers(self, facts):
        entry = self.whole(facts['add_entry'], Shape('the 64-bit stockpile addition', ADD_ENTRY_SHAPE))
        self.prefix(facts['hand_over'], Shape('the situation handover opening', HAND_OVER_OPENING_SHAPE))
        self.note('both consumers take the amount in 64 bits: the handover tests rcx, the stockpile adds a qword')
        return entry['resource_index']

    def dead_after(self, flow, address, register):
        block, index = flow.block_of(address)
        work, seen = [(block.start, index)], set()
        while work:
            start, position = work.pop()
            if (start, position) in seen:
                continue
            seen.add((start, position))
            current = flow.blocks[start]
            overwritten = False
            for instruction in current.instructions[position:]:
                read, written = accesses(instruction)
                if register in read or (is_call(instruction) and register in ('rdx', 'rcx', 'rsi', 'rdi', 'r8', 'r9')):
                    return False
                if register in written:
                    overwritten = True
                    break
            if overwritten:
                continue
            if current.exit is not None:
                return False
            work.extend((successor, 0) for successor in current.successors)
        return True

    def decode(self, code, address):
        listing = [Op(i) for i in self.image.cs.disasm(code, address)]
        if not listing or listing[-1].end != address + len(code):
            self.fail(f'{address:#x}: the bytes do not decode whole')
        return listing

    def patch(self, flow, site, multiply, what):
        length = len(NARROWING_BYTES)
        if self.image.read(site, length) != NARROWING_BYTES or site + length != multiply:
            self.fail(f'{what}: the narrowing is not where expected')
        for name, shape, code in (('original', NARROWING_SHAPE, NARROWING_BYTES), ('patched', WIDE_SHAPE, WIDE_BYTES)):
            listing = self.decode(code, site)
            parsed = Shape(name, shape)
            if len(code) != length or len(listing) != len(parsed) or parsed.match(listing) is None:
                self.fail(f'{what}: the {name} bytes are not the reviewed instructions')
        targets = {op.branch_target() for op in self.ops(flow.start)}
        if any(site <= target < site + length for target in targets if target is not None) or \
                self.image.branch_sites(range(site, site + length)):
            self.fail(f'{what}: a branch lands in the patched run')
        if flow.has_indirect_jump():
            self.fail(f'{what}: AddResource has an indirect jump')
        if not self.dead_after(flow, multiply, 'rdx'):
            self.fail(f'{what}: rdx is read after the patched run')
        block, index = flow.block_of(multiply)
        read, written = accesses(block.instructions[index])
        if block.instructions[index].mnemonic != 'imul' or read != {'rax'}:
            self.fail(f'{what}: the instruction after the run is not the multiply of rax')
        following = block.instructions[index + 1].address
        if 'rax' not in written and not self.dead_after(flow, following, 'rax'):
            self.fail(f'{what}: the whole units are read again after the multiply')
        return dict(site=hex(site), original=NARROWING_BYTES.hex(), patched=WIDE_BYTES.hex())

    def discover(self):
        start, facts = self.add_resource()
        end = self.routine(start, 'AddResource')[1]
        if next(d for d in self.image.frame_descriptions if d.start == start).has_lsda:
            self.fail('AddResource has landing pads')
        self.prove_module_class(start)
        facts['resource_index'] = self.prove_wide_consumers(facts)
        flow = ControlFlow(self.image, start, end)
        patches = [self.patch(flow, facts[f'{branch}_site'], facts[f'{branch}_multiply'], f'{branch} branch')
                   for branch in ('situation', 'stockpile')]
        self.note('both branches narrow the whole units to int32: a logical shift, a 32-bit add and movsxd rax, edx')
        self.note('no branch lands in either run, rdx is dead after it, and the multiply that follows rewrites the flags')
        self.facts = facts
        self.record('add_entry', *self.routine(facts['add_entry'], 'the stockpile addition'))
        return dict(resource_amount=dict(
            routine=self.record('add_resource', start, end),
            situation=dict(window=hex(facts['situation_window']), end=hex(facts['situation_end'])),
            stockpile=dict(window=hex(facts['stockpile_window']), end=hex(facts['stockpile_end']),
                           resource_index=hex(facts['resource_index']), frame=hex(-0x70)),
            patches=patches))


def fixture_bytes(image, search, section):
    data = bytearray(FIXTURE_MAGIC)
    data += struct.pack('<I', 2)
    for name in ('add_resource', 'add_entry'):
        record = search.records[name]
        rva, size = int(record['rva'], 16), record['size']
        data += struct.pack('<QI', rva, size) + record['sha256'].encode() + image.read(rva, size)
        data += struct.pack('<I', len(record['externals']))
        for external in record['externals']:
            data += struct.pack('<IIQ', FIXTURE_KINDS[external['kind']], int(external['offset'], 16),
                                int(external['target'], 16))
    for fact in FIXTURE_FACTS:
        data += struct.pack('<Q', search.facts[fact])
    patches = section['resource_amount']['patches']
    data += struct.pack('<I', len(patches))
    for patch in patches:
        original, patched = bytes.fromhex(patch['original']), bytes.fromhex(patch['patched'])
        data += struct.pack('<QI', int(patch['site'], 16), len(original))
        data += original.ljust(SITE_BYTES, b'\0') + patched.ljust(SITE_BYTES, b'\0')
    return bytes(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', type=Path, default=DEFAULT_BINARY)
    parser.add_argument('--section', type=Path)
    parser.add_argument('--fixture', type=Path)
    args = parser.parse_args()
    digest = hashlib.sha256(args.exe.read_bytes()).hexdigest()
    image = ElfImage(args.exe, expected_sha256=digest)
    search = ResourceAmount(image, digest[:8])
    section = search.discover()
    amount = section['resource_amount']
    print(f'{FEATURE} ({digest[:8]}): AddResource {amount["routine"]["rva"]} ({amount["routine"]["size"]} bytes, sha256 '
          f'{amount["routine"]["sha256"]})')
    for finding in search.findings:
        print(f'  - {finding}')
    for patch in amount['patches']:
        print(f'  patch {patch["site"]}: {patch["original"]} -> {patch["patched"]}')
    if args.section:
        args.section.parent.mkdir(parents=True, exist_ok=True)
        args.section.write_text(json.dumps(section, indent=2) + '\n', encoding='utf-8', newline='\n')
        print(f'  wrote {args.section}')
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
