import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_image import DEFAULT_BINARY, LINUX_4_6_2_SHA256, ElfImage
from render_cap_elf import external_records, externals

ANCHOR = 'Invalid script flag at %s'
FLAG_TRIGGER = 'CFlagTrigger'
HAS_FLAG_TRIGGER = 'CHasFlagTrigger'
FLAG_CONTAINER = 'CPdxIntegerFlags'
ID_ARRAY = 'CPdxArray<CPdxIntegerFlags::CIntFlag<unsigned short>, int>'
FIXTURE_MAGIC = b'SMTFLGL1'
MINIMUM_FACTORIES = 10
MINIMUM_CONTAINER_SITES = 10
ID_BYTES = 2
INLINE_BUFFER_BYTES = 16
INVALID_FLAG_ID = 0xffff
CONSTRUCTOR_WINDOW = 16

EVALUATOR = (
    r'push r15', r'push r14', r'push rbx',
    r'mov r14, rsi', r'mov r15, rdi',
    r'cmp qword ptr \[rdi \+ (?P<dynamic>0x[0-9a-f]+)\], 0',
    r'je (?P<static_path>0x[0-9a-f]+)',
    r'lea rdx, \[r15 \+ (?P<dynamic_string>0x[0-9a-f]+)\]',
    r'lea rsi, \[r15 \+ (?P<target_string>0x[0-9a-f]+)\]',
    r'lea rcx, \[r15 \+ (?P<location_string>0x[0-9a-f]+)\]',
    r'mov rdi, r14', r'mov r8d, 1',
    r'call (?P<resolver>0x[0-9a-f]+)',
    r'mov ebx, eax',
    r'jmp (?P<after_id>0x[0-9a-f]+)',
    r'(?P<at_static_path>)movzx ebx, word ptr \[r15 \+ (?P<flag>0x[0-9a-f]+)\]',
    r'(?P<at_after_id>)mov rax, qword ptr \[r15\]',
    r'mov rdi, r15', r'mov rsi, r14',
    r'call qword ptr \[rax \+ (?P<get_flags>0x[0-9a-f]+)\]',
    r'mov ecx, dword ptr \[rax \+ (?P<count>0x[0-9a-f]+)\]',
    r'test ecx, ecx',
    r'jle (?P<empty>0x[0-9a-f]+)',
    r'mov rdx, qword ptr \[rax \+ (?P<ids>0x[0-9a-f]+)\]',
    r'xor eax, eax',
    r'(?P<at_step>)cmp word ptr \[rdx \+ rax\*2\], bx',
    r'je (?P<found>0x[0-9a-f]+)',
    r'add rax, 1', r'cmp rcx, rax',
    r'jne (?P<step>0x[0-9a-f]+)',
    r'(?P<at_empty>)xor eax, eax',
    r'pop rbx', r'pop r14', r'pop r15', r'ret',
    r'(?P<at_found>)cmp eax, (?:-1|0xffffffff)', r'setne al',
    r'pop rbx', r'pop r14', r'pop r15', r'ret',
)
BRANCH_LABELS = ('static_path', 'after_id', 'empty', 'step', 'found')


def fail(message):
    raise SystemExit(f'flag_simd_elf: {message}')


def text(instruction):
    return f'{instruction.mnemonic} {instruction.op_str}'.strip()


def match_evaluator(image, start, end):
    listing = [i for i in image.instructions(start, end) if i.mnemonic != 'nop']
    if len(listing) != len(EVALUATOR):
        return None
    values, labels = {}, {}
    for instruction, pattern in zip(listing, EVALUATOR):
        found = re.fullmatch(pattern, text(instruction))
        if not found:
            return None
        for name, value in found.groupdict().items():
            if name.startswith('at_'):
                labels[name[3:]] = instruction.address
            else:
                values[name] = int(value, 16)
    if any(values[name] != labels[name] for name in BRANCH_LABELS):
        return None
    return values


class Discovery:
    def __init__(self, image):
        self.image = image

    def only_class(self, name):
        found = self.image.classes_named(name)
        if len(found) != 1:
            fail(f'{len(found)} classes are named {name}')
        return found[0]

    def primary_vtable(self, info):
        found = [v for v in self.image.vtables_by_typeinfo.get(info.address, []) if v.primary]
        if len(found) != 1:
            fail(f'{info.demangled} has {len(found)} primary vtables')
        return found[0]

    def derived_from(self, address):
        direct = [t for t in self.image.typeinfos.values() if any(b['base'] == address for b in t.bases)]
        return direct + [d for t in direct for d in self.derived_from(t.address)]

    def address_loads(self, target):
        by_function = {}
        for site in self.image.rip_reference_sites([target]).get(target, []):
            span = self.image.enclosing(site)
            if span:
                by_function.setdefault(span, []).append(site)
        return by_function

    def anchor(self, flag_vtable, has_flag_vtable):
        reporters = {int(r['function'][0], 16) for r in self.image.refs(re.escape(ANCHOR)) if r['function']}
        shared = [i for i, s in enumerate(has_flag_vtable.slots) if s in reporters and flag_vtable.slots[i] == s]
        if len(shared) != 1:
            fail(f'{ANCHOR!r}: {len(shared)} shared virtuals of {HAS_FLAG_TRIGGER} report it')
        return dict(slot=shared[0], function=hex(has_flag_vtable.slots[shared[0]]), functions_with_the_text=len(reporters))

    def evaluator(self, flag_vtable, has_flag_vtable):
        matches = []
        for slot, target in enumerate(has_flag_vtable.slots):
            if not isinstance(target, int):
                continue
            span = self.image.enclosing(target)
            if span is None or span[0] != target:
                continue
            values = match_evaluator(self.image, *span)
            if values:
                matches.append((slot, span, values))
        if len(matches) != 1:
            fail(f'{len(matches)} virtuals of {HAS_FLAG_TRIGGER} have the has-flag shape')
        slot, span, values = matches[0]
        introduced = len(flag_vtable.slots)
        if len(has_flag_vtable.slots) != introduced + 1 or values['get_flags'] != 8 * introduced:
            fail('the container virtual is not the one virtual the has-flag trigger introduces')
        if flag_vtable.slots[slot] == span[0]:
            fail('the evaluator is not an override of the has-flag trigger')
        return slot, span, values

    def coverage(self, has_flag, slot, evaluator, get_flags_slot):
        derived = self.derived_from(has_flag.address)
        other_evaluators, containers = [], {}
        for info in derived:
            slots = self.primary_vtable(info).slots
            if slots[slot] != evaluator:
                other_evaluators.append(info.demangled)
            containers.setdefault(slots[get_flags_slot], []).append(info.demangled)
        if other_evaluators:
            fail(f'classes with an evaluator of their own: {other_evaluators}')
        table_entries = sum(1 for value in self.image.relative_relocations.values() if value == evaluator)
        if table_entries != len(derived) + 1:
            fail(f'{table_entries} table entries hold the evaluator, for {len(derived) + 1} classes')
        direct = self.image.branch_sites([evaluator]).get(evaluator, [])
        for target in containers:
            if not isinstance(target, int) or not self.image.is_code(target):
                fail('a container virtual is not code')
        return dict(classes=len(derived) + 1, table_entries=table_entries, direct_branches=len(direct),
                    container_virtuals={hex(t): names for t, names in sorted(containers.items())})

    def trigger_layout(self, flag_vtable, values):
        data, inline = values['dynamic'] - 8, values['dynamic'] + 8
        string = values['dynamic_string']
        if data - string != INLINE_BUFFER_BYTES or values['target_string'] != inline + INLINE_BUFFER_BYTES:
            fail('the dynamic flag name is not one string between its start and the next member')
        stores = {
            'the invalid id': rf'mov word ptr \[(\w+) \+ {values["flag"]:#x}\], {INVALID_FLAG_ID:#x}',
            'the allocator tag': rf'mov dword ptr \[(\w+) \+ {string:#x}\], 0',
            'the allocator owner': rf'mov qword ptr \[(\w+) \+ {string + 8:#x}\], 0',
            'the data pointer': rf'mov qword ptr \[(\w+) \+ {data:#x}\], (\w+)',
            'the size': rf'mov qword ptr \[(\w+) \+ {values["dynamic"]:#x}\], 0',
            'the terminator': rf'mov byte ptr \[(\w+) \+ {inline:#x}\], 0',
        }
        factories, destructors = [], []
        for (start, end), sites in sorted(self.address_loads(flag_vtable.address_point).items()):
            lines = [text(i) for i in self.image.instructions(start, end)]
            invalid = re.compile(stores['the invalid id'])
            at = next((n for n, line in enumerate(lines) if invalid.fullmatch(line)), None)
            if at is not None:
                window = lines[at:at + CONSTRUCTOR_WINDOW]
                found = {what: next((m for m in (re.fullmatch(p, line) for line in window) if m), None)
                         for what, p in stores.items()}
                missing = [what for what, m in found.items() if m is None]
                if missing:
                    fail(f'{start:#x} constructs a flag trigger without {missing}')
                if len({m.group(1) for m in found.values()}) != 1:
                    fail(f'{start:#x} constructs a flag trigger through more than one register')
                owner, buffer = found['the data pointer'].groups()
                if f'lea {buffer}, [{owner} + {inline:#x}]' not in window:
                    fail(f'{start:#x}: the string does not start in its inline buffer')
                factories.append(start)
                continue
            comparison = next((n for n, line in enumerate(lines)
                               if re.fullmatch(rf'mov rsi, qword ptr \[\w+ \+ {data:#x}\]', line)), None)
            if comparison is not None:
                owner = re.search(r'\[(\w+) ', lines[comparison]).group(1)
                if lines[comparison + 1:comparison + 3] != [f'lea rax, [{owner} + {inline:#x}]', 'cmp rsi, rax']:
                    fail(f'{start:#x} releases the string without comparing it with its inline buffer')
                destructors.append(start)
        if len(factories) < MINIMUM_FACTORIES or not destructors:
            fail(f'{len(factories)} constructors and {len(destructors)} destructors show the trigger layout')
        return dict(
            string_object=hex(string), string_data=hex(data), string_size=hex(values['dynamic']),
            string_inline_buffer=hex(inline), allocator_bytes=INLINE_BUFFER_BYTES,
            libstdcxx='allocator (16 bytes), then data +0, size +8, inline buffer +16',
            invalid_flag_id=hex(INVALID_FLAG_ID), constructors=[hex(a) for a in factories],
            destructors=[hex(a) for a in destructors])

    def container_layout(self, values):
        array = self.primary_vtable(self.only_class(ID_ARRAY))
        fits = []
        for slot, target in enumerate(array.slots):
            if not isinstance(target, int):
                continue
            span = self.image.enclosing(target)
            joined = '\n'.join(text(i) for i in self.image.instructions(*span))
            found = re.search(r'mov (r\w+)d, dword ptr \[rdi \+ (0x\w+|\d+)\]\ncmp \1d, dword ptr \[rdi \+ (0x\w+|\d+)\]', joined)
            if not found:
                continue
            copied = re.search(r'mov rsi, qword ptr \[rbx \+ (0x\w+|\d+)\]\nadd (r\w+), \2\nmov rdi, rax\nmov rdx, \2\ncall', joined)
            if not copied or not re.search(rf'movsxd {copied.group(2)}, {found.group(1)}d', joined):
                continue
            fits.append(dict(slot=slot, function=hex(target), count=int(found.group(2), 0),
                             capacity=int(found.group(3), 0), data=int(copied.group(1), 0)))
        if len(fits) != 1:
            fail(f'{len(fits)} virtuals of the id array shrink it to its count')
        fit = fits[0]
        embedded = values['ids'] - fit['data']
        if embedded != values['count'] - fit['count'] or embedded != 8:
            fail('the evaluator reads something else than the id array behind the container table')
        container = self.primary_vtable(self.only_class(FLAG_CONTAINER))
        containers = self.container_sites(array.address_point, container)
        return dict(array_in_container=embedded, array_data=fit['data'], array_capacity=fit['capacity'],
                    array_count=fit['count'], id_bytes=ID_BYTES, shrink=fit['function'], container_sites=containers)

    def container_sites(self, array_point, container):
        paired, unpaired = [], []
        for (start, end), sites in sorted(self.address_loads(array_point).items()):
            stores, bases = [], []
            held = {}
            for instruction in self.image.instructions(start, end):
                line = text(instruction)
                target = self.image.rip_target(instruction)
                loaded = re.fullmatch(r'lea (r\w+), .*', line)
                adjusted = re.fullmatch(r'add (r\w+), 0x10', line)
                stored = re.fullmatch(r'mov qword ptr \[(r\w+)(?: \+ (0x\w+|\d+))?\], (r\w+)', line)
                if loaded:
                    held[loaded.group(1)] = target
                elif adjusted and held.get(adjusted.group(1)):
                    held[adjusted.group(1)] += 0x10
                elif stored:
                    where = (stored.group(1), int(stored.group(2) or '0', 0))
                    value = held.get(stored.group(3))
                    if value == array_point:
                        stores.append(where)
                    elif value == container.address_point:
                        bases.append(where)
            for register, offset in stores:
                (paired if (register, offset - 8) in bases else unpaired).append(start)
        if len(set(paired)) < MINIMUM_CONTAINER_SITES:
            fail(f'{len(set(paired))} constructors place the id array 8 bytes into the container')
        return dict(paired=len(set(paired)), array_alone=len(set(unpaired) - set(paired)))


def discover(image):
    discovery = Discovery(image)
    has_flag = discovery.only_class(HAS_FLAG_TRIGGER)
    flag_vtable = discovery.primary_vtable(discovery.only_class(FLAG_TRIGGER))
    has_flag_vtable = discovery.primary_vtable(has_flag)
    anchor = discovery.anchor(flag_vtable, has_flag_vtable)
    slot, (start, end), values = discovery.evaluator(flag_vtable, has_flag_vtable)
    code = image.read(start, end - start)
    records = externals(image, code, start)
    if records != [('call', records[0][1], values['resolver'])]:
        fail('the evaluator refers to something else than the dynamic flag resolver')
    coverage = discovery.coverage(has_flag, slot, start, values['get_flags'] // 8)
    trigger = discovery.trigger_layout(flag_vtable, values)
    container = discovery.container_layout(values)
    section = dict(
        has_flag=dict(rva=hex(start), size=end - start, sha256=hashlib.sha256(code).hexdigest(),
                      externals=[dict(kind=k, offset=hex(o), target=hex(t)) for k, o, t in records]),
        trigger_dynamic=hex(values['dynamic']), trigger_flag=hex(values['flag']),
        trigger_get_flags=hex(values['get_flags']), flags_ids=hex(values['ids']), flags_count=hex(values['count']),
        evidence=f"has_flag: {HAS_FLAG_TRIGGER}'s override of virtual {slot} ({8 * slot:#x}), the evaluator every one of "
                 f"its {coverage['classes']} classes shares; the class also holds the routine that reports '{ANCHOR}' "
                 f"(virtual {anchor['slot']}). The dynamic name is a string at +{trigger['string_object']}, its size at "
                 f"+{trigger['string_size']}; the container's id array starts at +0x8.")
    evidence = dict(
        anchor=anchor, evaluator_virtual=dict(slot=slot, table_offset=hex(8 * slot)),
        signature='bool (const trigger* rdi, scope* rsi), answer in al',
        container_virtual=dict(table_offset=hex(values['get_flags']), signature='container* (trigger* rdi, scope* rsi)',
                               introduced_by=HAS_FLAG_TRIGGER),
        scan='scalar: one 16-bit compare per step, no vector instruction, nothing read at or past the count',
        coverage=coverage, trigger=trigger, container=container)
    return section, evidence


def fixture(image, section, output):
    routine = section['has_flag']
    start, size = int(routine['rva'], 16), routine['size']
    code = image.read(start, size)
    if hashlib.sha256(code).hexdigest() != routine['sha256']:
        fail('has_flag: bytes differ from the section')
    reviewed = [(e['kind'], int(e['offset'], 16), int(e['target'], 16)) for e in routine['externals']]
    if externals(image, code, start) != reviewed:
        fail('has_flag: external references differ from the section')
    records = external_records(image, code, start)
    fields = [int(section[k], 16) for k in ('trigger_dynamic', 'trigger_flag', 'trigger_get_flags', 'flags_ids', 'flags_count')]
    data = FIXTURE_MAGIC + struct.pack('<QI', start, size) + routine['sha256'].encode()
    data += struct.pack('<5Q', *fields) + struct.pack('<I', len(records)) + code
    for record in records:
        data += struct.pack('<IIIQ', *record)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


def main():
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
        fail(str(error))
    section, evidence = discover(image)
    write_json(args.output, dict(executable_sha256=image.sha256, game_launched=False,
                                 status='discovery report, not a manifest', flag_scan=section, evidence=evidence))
    if args.section:
        write_json(args.section, section)
    if args.fixture:
        fixture(image, section, args.fixture)
    print(f'has-flag evaluator {section["has_flag"]["rva"]} ({section["has_flag"]["size"]} bytes, '
          f'{evidence["coverage"]["classes"]} classes); dynamic {section["trigger_dynamic"]}, id {section["trigger_flag"]}, '
          f'container virtual {section["trigger_get_flags"]}, ids {section["flags_ids"]}, count {section["flags_count"]}; '
          f'wrote {args.output}')


if __name__ == '__main__':
    main()
