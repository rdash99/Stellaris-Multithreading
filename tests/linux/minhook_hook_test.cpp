#include "MinHook.h"
#include "hook_test_support.hpp"
#include "platform/linux/minhook_linux.hpp"
#include "platform/linux/trampoline_slots.hpp"
#include <array>
#include <cstring>

using smt::test::expect;

namespace {
volatile int observed_calls = 0;

extern "C" __attribute__((noinline, noclone)) int weighted_sum(int first, int second) {
    int sum = first * 3 + second;
    asm volatile("" : "+r"(sum));
    observed_calls = observed_calls + 1;
    return sum ^ (first & 7);
}

extern "C" __attribute__((noinline, noclone)) int scaled_difference(int first, int second) {
    int difference = (first - second) * 5;
    asm volatile("" : "+r"(difference));
    observed_calls = observed_calls + 1;
    return difference + 11;
}

extern "C" __attribute__((noinline, noclone)) int folded_product(int first, int second) {
    int product = first * second;
    asm volatile("" : "+r"(product));
    observed_calls = observed_calls + 1;
    return product - (second >> 1);
}

using BinaryFunction = int (*)(int, int);
BinaryFunction original_weighted_sum = nullptr;
BinaryFunction original_scaled_difference = nullptr;
BinaryFunction original_folded_product = nullptr;

int detour_weighted_sum(int first, int second) { return original_weighted_sum(first, second) + 100000; }
int detour_scaled_difference(int first, int second) { return original_scaled_difference(first, second) + 200000; }
int detour_folded_product(int first, int second) { return original_folded_product(first, second) + 300000; }

int call_weighted_sum(int first, int second) {
    BinaryFunction volatile function = weighted_sum;
    return function(first, second);
}
int call_scaled_difference(int first, int second) {
    BinaryFunction volatile function = scaled_difference;
    return function(first, second);
}
int call_folded_product(int first, int second) {
    BinaryFunction volatile function = folded_product;
    return function(first, second);
}

constexpr int expected_weighted_sum = (7 * 3 + 5) ^ 7;
constexpr int expected_scaled_difference = (7 - 5) * 5 + 11;
constexpr int expected_folded_product = 7 * 5 - 2;

using Prologue = std::array<unsigned char, 24>;

Prologue prologue_of(const void* function) {
    Prologue bytes{};
    auto address = reinterpret_cast<std::uintptr_t>(function) - 8;
    asm("" : "+r"(address));
    std::memcpy(bytes.data(), reinterpret_cast<const unsigned char*>(address), bytes.size());
    return bytes;
}

bool starts_with_jump(const void* function) { return *static_cast<const unsigned char*>(function) == 0xE9; }

void hooks_and_calls_the_original() {
    expect(MH_Initialize() == MH_OK, "MH_Initialize");
    expect(MH_Initialize() == MH_ERROR_ALREADY_INITIALIZED, "a second MH_Initialize is refused");
    const Prologue untouched = prologue_of(reinterpret_cast<void*>(weighted_sum));
    const int protection_before = smt::test::protection_of(reinterpret_cast<void*>(weighted_sum));
    expect(call_weighted_sum(7, 5) == expected_weighted_sum, "the target works before hooking");
    expect(MH_CreateHook(reinterpret_cast<void*>(weighted_sum), reinterpret_cast<void*>(detour_weighted_sum),
                         reinterpret_cast<void**>(&original_weighted_sum)) == MH_OK,
           "MH_CreateHook on a noinline function");
    expect(MH_CreateHook(reinterpret_cast<void*>(weighted_sum), reinterpret_cast<void*>(detour_weighted_sum),
                         nullptr) == MH_ERROR_ALREADY_CREATED,
           "a second MH_CreateHook on the same target is refused");
    expect(prologue_of(reinterpret_cast<void*>(weighted_sum)) == untouched, "creating a hook writes nothing to the target");
    expect(original_weighted_sum(7, 5) == expected_weighted_sum, "the trampoline runs the original before enabling");
    const auto trampoline = reinterpret_cast<std::uintptr_t>(original_weighted_sum);
    expect(smt::test::distance_between(trampoline, reinterpret_cast<std::uintptr_t>(weighted_sum)) <
               smt::platform::trampoline_reach,
           "the trampoline lies within reach of the target");
    expect(smt::test::protection_of(reinterpret_cast<void*>(original_weighted_sum)) == (PROT_READ | PROT_EXEC), "the trampoline page is read and execute only");

    expect(MH_EnableHook(reinterpret_cast<void*>(weighted_sum)) == MH_OK, "MH_EnableHook");
    expect(MH_EnableHook(reinterpret_cast<void*>(weighted_sum)) == MH_ERROR_ENABLED, "enabling twice is refused");
    expect(starts_with_jump(reinterpret_cast<void*>(weighted_sum)), "the enabled target starts with a near jump");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum + 100000, "calls reach the detour");
    expect(original_weighted_sum(7, 5) == expected_weighted_sum, "the detour's original runs the real function");
    expect(smt::test::protection_of(reinterpret_cast<void*>(weighted_sum)) == protection_before,
           "the target page keeps its original protection after enabling");
    expect(!(protection_before & PROT_WRITE), "the target page is not writable");
    expect(smt::platform::last_hook_freeze_status() == smt::platform::FreezeStatus::frozen, "the enable froze the world");

    expect(MH_DisableHook(reinterpret_cast<void*>(weighted_sum)) == MH_OK, "MH_DisableHook");
    expect(MH_DisableHook(reinterpret_cast<void*>(weighted_sum)) == MH_ERROR_DISABLED, "disabling twice is refused");
    expect(prologue_of(reinterpret_cast<void*>(weighted_sum)) == untouched, "disabling restores the exact original bytes");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum, "calls reach the original after disabling");

    expect(MH_EnableHook(reinterpret_cast<void*>(weighted_sum)) == MH_OK, "re-enabling");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum + 100000, "calls reach the detour after re-enabling");
    expect(MH_RemoveHook(reinterpret_cast<void*>(weighted_sum)) == MH_OK, "MH_RemoveHook on an enabled hook");
    expect(MH_RemoveHook(reinterpret_cast<void*>(weighted_sum)) == MH_ERROR_NOT_CREATED, "removing twice is refused");
    expect(prologue_of(reinterpret_cast<void*>(weighted_sum)) == untouched, "removing restores the exact original bytes");
    expect(smt::test::protection_of(reinterpret_cast<void*>(weighted_sum)) == protection_before,
           "the target page keeps its original protection after removing");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum, "calls reach the original after removing");
}

void queues_and_applies() {
    const Prologue untouched_sum = prologue_of(reinterpret_cast<void*>(weighted_sum));
    const Prologue untouched_difference = prologue_of(reinterpret_cast<void*>(scaled_difference));
    const Prologue untouched_product = prologue_of(reinterpret_cast<void*>(folded_product));
    expect(MH_CreateHook(reinterpret_cast<void*>(weighted_sum), reinterpret_cast<void*>(detour_weighted_sum),
                         reinterpret_cast<void**>(&original_weighted_sum)) == MH_OK &&
               MH_CreateHook(reinterpret_cast<void*>(scaled_difference), reinterpret_cast<void*>(detour_scaled_difference),
                             reinterpret_cast<void**>(&original_scaled_difference)) == MH_OK &&
               MH_CreateHook(reinterpret_cast<void*>(folded_product), reinterpret_cast<void*>(detour_folded_product),
                             reinterpret_cast<void**>(&original_folded_product)) == MH_OK,
           "three hooks created");
    expect(smt::platform::trampoline_block_count() == 1, "the trampolines share one block");
    expect(MH_QueueEnableHook(reinterpret_cast<void*>(weighted_sum)) == MH_OK &&
               MH_QueueEnableHook(reinterpret_cast<void*>(scaled_difference)) == MH_OK &&
               MH_QueueEnableHook(reinterpret_cast<void*>(folded_product)) == MH_OK,
           "three hooks queued for enabling");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum, "queuing alone changes nothing");
    expect(MH_ApplyQueued() == MH_OK, "MH_ApplyQueued");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum + 100000 &&
               call_scaled_difference(7, 5) == expected_scaled_difference + 200000 &&
               call_folded_product(7, 5) == expected_folded_product + 300000,
           "every queued hook is enabled");
    expect(MH_QueueDisableHook(reinterpret_cast<void*>(scaled_difference)) == MH_OK, "one hook queued for disabling");
    expect(MH_ApplyQueued() == MH_OK, "applying a single queued disable");
    expect(call_weighted_sum(7, 5) == expected_weighted_sum + 100000 &&
               call_scaled_difference(7, 5) == expected_scaled_difference &&
               call_folded_product(7, 5) == expected_folded_product + 300000,
           "only the queued hook is disabled");
    expect(prologue_of(reinterpret_cast<void*>(scaled_difference)) == untouched_difference,
           "the disabled hook's bytes are the original ones");
    expect(MH_QueueDisableHook(MH_ALL_HOOKS) == MH_OK && MH_ApplyQueued() == MH_OK, "queue disable of all hooks");
    expect(prologue_of(reinterpret_cast<void*>(weighted_sum)) == untouched_sum &&
               prologue_of(reinterpret_cast<void*>(folded_product)) == untouched_product,
           "every target has its original bytes after disabling all");
    expect(MH_EnableHook(MH_ALL_HOOKS) == MH_OK, "MH_EnableHook of all hooks");
    expect(call_scaled_difference(7, 5) == expected_scaled_difference + 200000, "enabling all reaches every detour");
    expect(MH_DisableHook(MH_ALL_HOOKS) == MH_OK, "MH_DisableHook of all hooks");
    expect(call_scaled_difference(7, 5) == expected_scaled_difference, "disabling all reaches every original");
    expect(MH_EnableHook(MH_ALL_HOOKS) == MH_OK, "enabling all again before uninitializing");
    expect(MH_Uninitialize() == MH_OK, "MH_Uninitialize");
    expect(prologue_of(reinterpret_cast<void*>(weighted_sum)) == untouched_sum &&
               prologue_of(reinterpret_cast<void*>(scaled_difference)) == untouched_difference &&
               prologue_of(reinterpret_cast<void*>(folded_product)) == untouched_product,
           "uninitializing restores every target");
    expect(MH_EnableHook(MH_ALL_HOOKS) == MH_ERROR_NOT_INITIALIZED, "calls after MH_Uninitialize are refused");
}

void reports_errors() {
    expect(MH_Initialize() == MH_OK, "initializing again after uninitializing");
    static unsigned char data_bytes[64];
    expect(MH_CreateHook(data_bytes, reinterpret_cast<void*>(detour_weighted_sum), nullptr) == MH_ERROR_NOT_EXECUTABLE,
           "hooking data is refused as not executable");
    expect(MH_EnableHook(reinterpret_cast<void*>(folded_product)) == MH_ERROR_NOT_CREATED, "enabling an unknown hook is refused");
    expect(std::strcmp(MH_StatusToString(MH_ERROR_MEMORY_PROTECT), "MH_ERROR_MEMORY_PROTECT") == 0, "MH_StatusToString");
    expect(MH_Uninitialize() == MH_OK, "uninitializing with no hooks");
}
}

int main() {
    hooks_and_calls_the_original();
    queues_and_applies();
    reports_errors();
    return smt::test::finish("minhook_hook_test");
}
