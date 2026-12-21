#include "MinHook.h"
#include "hook_test_support.hpp"
#include <cstring>
#include <initializer_list>

using smt::test::expect;

namespace {
constexpr std::size_t code_page = 0x0000;
constexpr std::size_t data_page = 0x1000;
constexpr std::size_t buffer_size = 0x2000;
constexpr std::uintptr_t four_gigabytes = 0x100000000;
constexpr std::uintptr_t two_gigabytes = 0x80000000;

struct FarCode {
    unsigned char* base = nullptr;

    void put(std::size_t offset, std::initializer_list<unsigned char> bytes) const {
        std::memcpy(base + offset, bytes.begin(), bytes.size());
    }
    void put_relative(std::size_t field, std::size_t next_instruction, std::size_t destination) const {
        const auto displacement = static_cast<std::int32_t>(static_cast<std::int64_t>(destination) -
                                                            static_cast<std::int64_t>(next_instruction));
        std::memcpy(base + field, &displacement, sizeof displacement);
    }
    void set_data(std::size_t offset, std::int32_t value) const { std::memcpy(base + data_page + offset, &value, sizeof value); }
    void* at(std::size_t offset) const { return base + offset; }
};

constexpr std::size_t branch_then_lea = 0x00;
constexpr std::size_t call_first = 0x40;
constexpr std::size_t call_helper = 0x60;
constexpr std::size_t short_jump_first = 0x80;
constexpr std::size_t compare_with_immediate = 0xA0;
constexpr std::size_t patched_above = 0xC0;
constexpr std::size_t mov_first = 0xE0;

void assemble(const FarCode& code) {
    std::memset(code.base, 0xCC, data_page);
    code.put(branch_then_lea, {0x85, 0xFF, 0x74, 0x0C, 0x48, 0x8D, 0x05, 0, 0, 0, 0, 0x8B, 0x00, 0x01, 0xF8, 0xC3,
                               0x8B, 0x05, 0, 0, 0, 0, 0xC3});
    code.put_relative(branch_then_lea + 0x07, branch_then_lea + 0x0B, data_page + 0x0);
    code.put_relative(branch_then_lea + 0x12, branch_then_lea + 0x16, data_page + 0x4);

    code.put(call_first, {0xE8, 0, 0, 0, 0, 0x83, 0xC0, 0x01, 0xC3});
    code.put_relative(call_first + 0x01, call_first + 0x05, call_helper);
    code.put(call_helper, {0x8D, 0x47, 0x28, 0xC3});

    code.put(short_jump_first, {0xEB, 0x0E});
    code.put(short_jump_first + 0x10, {0x8D, 0x47, 0x03, 0xC3});

    code.put(compare_with_immediate, {0x31, 0xC0, 0x83, 0x3D, 0, 0, 0, 0, 0x05, 0x0F, 0x9F, 0xC0, 0x01, 0xF8, 0xC3});
    code.put_relative(compare_with_immediate + 0x04, compare_with_immediate + 0x09, data_page + 0x8);

    code.put(patched_above, {0x8D, 0x47, 0x05, 0xC3, 0x0F, 0x0B});

    code.put(mov_first, {0x8B, 0x05, 0, 0, 0, 0, 0x01, 0xF8, 0xC3});
    code.put_relative(mov_first + 0x02, mov_first + 0x06, data_page + 0xC);

    code.set_data(0x0, 100);
    code.set_data(0x4, 7);
    code.set_data(0x8, 9);
    code.set_data(0xC, 1000);
}

using UnaryFunction = int (*)(int);
constexpr std::size_t function_count = 6;
constexpr std::size_t function_offsets[function_count] = {branch_then_lea, call_first, short_jump_first,
                                                          compare_with_immediate, patched_above, mov_first};
UnaryFunction originals[function_count] = {};

template <std::size_t Index> int doubling_detour(int value) { return originals[Index](value) * 2; }

constexpr UnaryFunction detours[function_count] = {doubling_detour<0>, doubling_detour<1>, doubling_detour<2>,
                                                   doubling_detour<3>, doubling_detour<4>, doubling_detour<5>};

int call(const FarCode& code, std::size_t offset, int value) {
    UnaryFunction volatile function = reinterpret_cast<UnaryFunction>(code.at(offset));
    return function(value);
}

void refuses_an_operand_out_of_reach() {
    constexpr std::size_t guard_size = 0x10000;
    constexpr std::size_t mapping_size = guard_size + 0x1000;
    void* placed = smt::test::map_far_from(reinterpret_cast<std::uintptr_t>(&refuses_an_operand_out_of_reach),
                                           mapping_size, four_gigabytes * 4);
    expect(placed != nullptr, "a second far buffer with a guard region below it");
    if (!placed) return;
    unsigned char* code = static_cast<unsigned char*>(placed) + guard_size;
    mprotect(placed, guard_size, PROT_NONE);
    const unsigned char load_far_below[] = {0x8B, 0x05, 0x00, 0x01, 0x00, 0x80, 0xC3};
    std::memset(code, 0xCC, 0x1000);
    std::memcpy(code, load_far_below, sizeof load_far_below);
    mprotect(code, 0x1000, PROT_READ | PROT_EXEC);
    expect(MH_Initialize() == MH_OK, "MH_Initialize for the out-of-reach case");
    void* original = nullptr;
    expect(MH_CreateHook(code, reinterpret_cast<void*>(doubling_detour<0>), &original) == MH_ERROR_UNSUPPORTED_FUNCTION,
           "a rip-relative operand the trampoline cannot reach is refused, not truncated");
    expect(original == nullptr, "no trampoline is handed out for the refused hook");
    expect(MH_Uninitialize() == MH_OK, "MH_Uninitialize after the refusal");
    munmap(placed, mapping_size);
}

int expected_result(std::size_t index, int value, int data_a) {
    switch (index) {
    case 0: return value == 0 ? 7 : data_a + value;
    case 1: return value + 41;
    case 2: return value + 3;
    case 3: return value + 1;
    case 4: return value + 5;
    default: return value + 1000;
    }
}

bool every_function_returns(const FarCode& code, int multiplier, int data_a) {
    for (std::size_t index = 0; index < function_count; ++index)
        for (int value : {0, 5, 31})
            if (call(code, function_offsets[index], value) != expected_result(index, value, data_a) * multiplier)
                return false;
    return true;
}

bool every_original_returns(int data_a) {
    for (std::size_t index = 0; index < function_count; ++index)
        for (int value : {0, 5, 31})
            if (originals[index](value) != expected_result(index, value, data_a)) return false;
    return true;
}
}

int main() {
    const auto anchor = reinterpret_cast<std::uintptr_t>(&main);
    void* placed = smt::test::map_far_from(anchor, buffer_size, four_gigabytes * 4);
    expect(placed != nullptr, "a code buffer is mapped far from the test's own code");
    if (!placed) return smt::test::finish("minhook_relocation_test");
    FarCode code{static_cast<unsigned char*>(placed)};
    assemble(code);
    mprotect(code.base + code_page, data_page, PROT_READ | PROT_EXEC);
    std::printf("INFO: far code at %p, test code at %p\n", placed, reinterpret_cast<void*>(anchor));
    expect(smt::test::distance_between(reinterpret_cast<std::uintptr_t>(placed), anchor) > four_gigabytes,
           "the detours are out of rel32 reach of the targets");
    expect(every_function_returns(code, 1, 100), "the hand-assembled functions work before hooking");

    unsigned char untouched[data_page];
    std::memcpy(untouched, code.base, data_page);

    expect(MH_Initialize() == MH_OK, "MH_Initialize");
    bool created = true;
    bool near = true;
    for (std::size_t index = 0; index < function_count; ++index) {
        const MH_STATUS status = MH_CreateHook(code.at(function_offsets[index]), reinterpret_cast<void*>(detours[index]),
                                               reinterpret_cast<void**>(&originals[index]));
        if (status != MH_OK) {
            std::printf("INFO: function %zu: %s\n", index, MH_StatusToString(status));
            created = false;
            continue;
        }
        near = near && smt::test::distance_between(reinterpret_cast<std::uintptr_t>(originals[index]),
                                                   reinterpret_cast<std::uintptr_t>(placed)) < two_gigabytes;
    }
    expect(created, "every hand-assembled function can be hooked");
    if (!created) return smt::test::finish("minhook_relocation_test");
    expect(near, "every trampoline lies within 2 GB of the far code");
    expect(std::memcmp(untouched, code.base, data_page) == 0, "creating the hooks leaves the far code untouched");
    expect(every_original_returns(100), "every trampoline reproduces its function before enabling");

    expect(MH_QueueEnableHook(MH_ALL_HOOKS) == MH_OK && MH_ApplyQueued() == MH_OK, "every hook enabled at once");
    expect(every_function_returns(code, 2, 100), "every call reaches its detour through the relay");
    expect(every_original_returns(100), "the relocated jcc, lea, call, short jump, cmp and mov all keep their meaning");
    code.set_data(0x0, 250);
    expect(every_original_returns(250) && every_function_returns(code, 2, 250),
           "the relocated rip-relative lea reads the live data, not a copy");
    const unsigned char* above = code.base + patched_above - 5;
    expect(above[0] == 0xE9 && code.base[patched_above] == 0xEB && code.base[patched_above + 1] == 0xF9,
           "a function too short for a near jump is patched from the padding above it");
    expect(smt::test::protection_of(code.base) == (PROT_READ | PROT_EXEC), "the far code page is read and execute again");

    expect(MH_QueueDisableHook(MH_ALL_HOOKS) == MH_OK && MH_ApplyQueued() == MH_OK, "every hook disabled at once");
    expect(std::memcmp(untouched, code.base, data_page) == 0, "disabling restores every original byte, the padding too");
    expect(every_function_returns(code, 1, 250), "the far functions work again after disabling");
    expect(MH_EnableHook(code.at(patched_above)) == MH_OK, "the patch-above hook enabled alone");
    expect(call(code, patched_above, 3) == 16, "the patch-above hook reaches its detour");
    for (std::size_t index = 0; index < function_count; ++index) MH_RemoveHook(code.at(function_offsets[index]));
    expect(std::memcmp(untouched, code.base, data_page) == 0, "removing restores every original byte");
    expect(MH_Uninitialize() == MH_OK, "MH_Uninitialize");
    munmap(placed, buffer_size);
    refuses_an_operand_out_of_reach();
    return smt::test::finish("minhook_relocation_test");
}
