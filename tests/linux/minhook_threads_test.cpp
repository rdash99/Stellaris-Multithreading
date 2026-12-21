#include "MinHook.h"
#include "hook_test_support.hpp"
#include "platform/linux/minhook_linux.hpp"
#include <atomic>
#include <chrono>
#include <climits>
#include <cstring>
#include <linux/futex.h>
#include <thread>
#include <vector>

using smt::test::expect;
using namespace std::chrono_literals;

namespace {
volatile int hot_sink = 0;

extern "C" __attribute__((noinline, noclone)) int hot_function(int value) {
    int mixed = value * 2654435761u;
    asm volatile("" : "+r"(mixed));
    hot_sink = mixed;
    return (mixed >> 7) ^ value;
}

int expected_hot(int value) {
    int mixed = value * 2654435761u;
    return (mixed >> 7) ^ value;
}

using HotFunction = int (*)(int);
HotFunction original_hot = nullptr;
std::atomic<std::uint64_t> detour_calls{0};

int detour_hot(int value) {
    detour_calls.fetch_add(1, std::memory_order_relaxed);
    return original_hot(value);
}

void toggles_while_threads_run_inside_the_target() {
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> wrong_results{0};
    std::atomic<std::uint64_t> calls{0};
    std::vector<std::thread> callers;
    for (int caller = 0; caller < 6; ++caller) {
        callers.emplace_back([&, caller] {
            HotFunction volatile function = hot_function;
            int value = caller;
            while (!stop.load(std::memory_order_relaxed)) {
                if (function(value) != expected_hot(value)) wrong_results.fetch_add(1, std::memory_order_relaxed);
                calls.fetch_add(1, std::memory_order_relaxed);
                ++value;
            }
        });
    }
    while (calls.load() < 100000) std::this_thread::sleep_for(1ms);
    const MH_STATUS created = MH_CreateHook(reinterpret_cast<void*>(hot_function), reinterpret_cast<void*>(detour_hot),
                                            reinterpret_cast<void**>(&original_hot));
    if (created != MH_OK) std::printf("INFO: %s\n", MH_StatusToString(created));
    expect(created == MH_OK, "hooking a function other threads are calling");
    int switched = 0;
    for (int round = 0; round < 400; ++round) {
        MH_STATUS status;
        if (round % 4 == 0) status = MH_EnableHook(reinterpret_cast<void*>(hot_function));
        else if (round % 4 == 1) status = MH_DisableHook(reinterpret_cast<void*>(hot_function));
        else if (round % 4 == 2) status = MH_QueueEnableHook(reinterpret_cast<void*>(hot_function)) == MH_OK ? MH_ApplyQueued() : MH_UNKNOWN;
        else status = MH_QueueDisableHook(MH_ALL_HOOKS) == MH_OK ? MH_ApplyQueued() : MH_UNKNOWN;
        if (status == MH_OK) ++switched;
    }
    const std::uint64_t calls_before = calls.load();
    std::this_thread::sleep_for(20ms);
    stop = true;
    for (std::thread& caller : callers) caller.join();
    std::printf("INFO: %llu calls, %llu through the detour\n", static_cast<unsigned long long>(calls.load()),
                static_cast<unsigned long long>(detour_calls.load()));
    expect(switched == 400, "400 enable and disable rounds while six threads call the target");
    expect(wrong_results.load() == 0, "every call returned the right value through every switch");
    expect(detour_calls.load() > 0, "calls went through the detour while it was enabled");
    expect(calls.load() > calls_before, "the callers kept running after the last switch");
    expect(MH_RemoveHook(reinterpret_cast<void*>(hot_function)) == MH_OK, "removing the hot hook");
}

constexpr std::size_t wait_wrapper = 0x00;
constexpr std::size_t waiting_target = 0x40;
constexpr std::size_t counting_detour = 0x80;
constexpr std::size_t data_page = 0x1000;
constexpr std::size_t detour_counter = data_page + 0x0;
constexpr std::size_t detour_destination = data_page + 0x8;
constexpr std::size_t syscall_offset = 1;
constexpr std::size_t syscall_length = 2;

void put_relative(unsigned char* base, std::size_t field, std::size_t next_instruction, std::size_t destination) {
    const auto displacement = static_cast<std::int32_t>(static_cast<std::int64_t>(destination) -
                                                        static_cast<std::int64_t>(next_instruction));
    std::memcpy(base + field, &displacement, sizeof displacement);
}

unsigned char* assemble_waiting_code() {
    auto* base = static_cast<unsigned char*>(
        mmap(nullptr, 0x2000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    std::memset(base, 0xCC, data_page);
    std::memset(base + data_page, 0, data_page);
    const unsigned char wrapper[] = {0x89, 0xF2, 0xBE, FUTEX_WAIT_PRIVATE, 0x00, 0x00, 0x00, 0x45, 0x31, 0xD2,
                                     0xB8, SYS_futex, 0x00, 0x00, 0x00, 0xE8, 0, 0, 0, 0, 0xC3};
    std::memcpy(base + wait_wrapper, wrapper, sizeof wrapper);
    put_relative(base, wait_wrapper + 0x10, wait_wrapper + 0x14, waiting_target);
    const unsigned char target[] = {0x90, 0x0F, 0x05, 0x90, 0x90, 0xC3};
    std::memcpy(base + waiting_target, target, sizeof target);
    const unsigned char detour[] = {0xF0, 0x48, 0xFF, 0x05, 0, 0, 0, 0, 0xFF, 0x25, 0, 0, 0, 0};
    std::memcpy(base + counting_detour, detour, sizeof detour);
    put_relative(base, counting_detour + 0x04, counting_detour + 0x08, detour_counter);
    put_relative(base, counting_detour + 0x0A, counting_detour + 0x0E, detour_destination);
    mprotect(base, data_page, PROT_READ | PROT_EXEC);
    return base;
}

bool wait_until_blocked_at(pid_t thread_id, std::uintptr_t program_counter) {
    for (int attempt = 0; attempt < 2000; ++attempt) {
        const smt::test::ThreadSyscall state = smt::test::thread_syscall(thread_id);
        if (state.blocked && state.number == SYS_futex && state.program_counter == program_counter) return true;
        std::this_thread::sleep_for(1ms);
    }
    return false;
}

void futex_wake(std::atomic<int>& word) {
    syscall(SYS_futex, reinterpret_cast<int*>(&word), FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

void moves_a_thread_parked_inside_the_patched_bytes() {
    unsigned char* code = assemble_waiting_code();
    using WaitFunction = long (*)(std::atomic<int>*, int);
    const auto wait_on = reinterpret_cast<WaitFunction>(code + wait_wrapper);
    std::atomic<int> word{0};
    std::atomic<bool> stop{false};
    std::atomic<pid_t> waiter_id{0};
    std::atomic<std::uint64_t> returns{0};
    std::thread waiter([&] {
        waiter_id = smt::test::current_thread_id();
        while (!stop.load()) {
            wait_on(&word, 0);
            returns.fetch_add(1);
        }
    });
    while (waiter_id.load() == 0) std::this_thread::sleep_for(1ms);
    const auto target = reinterpret_cast<std::uintptr_t>(code + waiting_target);
    const std::uintptr_t after_syscall = syscall_offset + syscall_length;
    expect(wait_until_blocked_at(waiter_id.load(), target + after_syscall),
           "the waiting thread is blocked on a syscall inside the target's first five bytes");

    void* trampoline = nullptr;
    expect(MH_CreateHook(code + waiting_target, code + counting_detour, &trampoline) == MH_OK,
           "hooking the target the thread is parked in");
    const auto trampoline_address = reinterpret_cast<std::uintptr_t>(trampoline);
    std::memcpy(code + detour_destination, &trampoline_address, sizeof trampoline_address);

    expect(MH_EnableHook(code + waiting_target) == MH_OK, "enabling while the thread is parked in the patched bytes");
    expect(wait_until_blocked_at(waiter_id.load(), trampoline_address + after_syscall),
           "the parked thread was moved to the same instruction in the trampoline");
    expect(returns.load() == 0, "the moved thread is still waiting, its syscall restarted");

    word = 1;
    futex_wake(word);
    while (returns.load() < 1000) std::this_thread::sleep_for(1ms);
    std::uint64_t counted = 0;
    std::memcpy(&counted, code + detour_counter, sizeof counted);
    expect(counted > 0, "after waking, the thread returned and its next calls went through the detour");

    word = 0;
    expect(wait_until_blocked_at(waiter_id.load(), trampoline_address + after_syscall),
           "the hooked thread now waits inside the trampoline");
    expect(MH_DisableHook(code + waiting_target) == MH_OK, "disabling while the thread waits in the trampoline");
    expect(wait_until_blocked_at(waiter_id.load(), target + after_syscall),
           "the thread waiting in the trampoline was moved back into the original target");

    stop = true;
    word = 1;
    futex_wake(word);
    waiter.join();
    expect(true, "the moved thread finished normally");
    expect(MH_RemoveHook(code + waiting_target) == MH_OK, "removing the waiting hook");
    munmap(code, 0x2000);
}
}

int main() {
    expect(MH_Initialize() == MH_OK, "MH_Initialize");
    toggles_while_threads_run_inside_the_target();
    moves_a_thread_parked_inside_the_patched_bytes();
    expect(MH_Uninitialize() == MH_OK, "MH_Uninitialize");
    return smt::test::finish("minhook_threads_test");
}
