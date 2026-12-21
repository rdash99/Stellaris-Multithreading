#include "build_guard.hpp"
#include "code_patch.hpp"
#include "hook_test_support.hpp"
#include "platform/linux/code_write.hpp"
#include "platform/linux/thread_freeze.hpp"
#include <atomic>
#include <chrono>
#include <climits>
#include <csignal>
#include <fcntl.h>
#include <linux/futex.h>
#include <string>
#include <thread>
#include <vector>

using smt::test::expect;
using namespace std::chrono_literals;

namespace {
constexpr std::size_t page = 0x1000;
constexpr int read_execute = PROT_READ | PROT_EXEC;
constexpr std::uint64_t first_feature = smt::fleet_parallel_grain;
constexpr std::uint64_t second_feature = smt::combat_no_copy;
constexpr std::uint64_t both_features = first_feature | second_feature;
constexpr unsigned char spin_in_place[] = {0xEB, 0xFE};
constexpr unsigned char two_nops[] = {0x90, 0x90};

std::string last_failure_reason;
void remember_failure(const char*, const void*, const char* reason) noexcept { last_failure_reason = reason; }
bool last_failure_mentions(const char* text) { return last_failure_reason.find(text) != std::string::npos; }

unsigned char* map_pages(std::size_t size) {
    void* placed = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (placed == MAP_FAILED) std::abort();
    std::memset(placed, 0xCC, size);
    return static_cast<unsigned char*>(placed);
}

bool holds(const unsigned char* at, const void* bytes, std::size_t size) { return std::memcmp(at, bytes, size) == 0; }

bool put_code(unsigned char* at, const void* bytes, std::size_t size) {
    return smt::platform::write_code(at, bytes, size).written;
}

using ReturnsInt = int (*)();
int call(const unsigned char* code) { return reinterpret_cast<ReturnsInt>(reinterpret_cast<std::uintptr_t>(code))(); }

struct ReviewedImage {
    static constexpr std::size_t first_rva = page - 8;
    static constexpr std::size_t second_rva = 2 * page;
    static constexpr std::size_t routine_size = 16;
    unsigned char* base = map_pages(3 * page);
    char first_hash[65], second_hash[65];
    smt::CodePatch patches[2]{};
    smt::BuildAdapter build{};

    ReviewedImage() {
        const unsigned char first[routine_size] = {0x90, 0x90, 0x90, 0x90, 0xB8, 11, 0, 0, 0, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC};
        const unsigned char second[routine_size] = {0xB8, 21, 0, 0, 0, 0x83, 0xC0, 1, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC};
        std::memcpy(base + first_rva, first, sizeof first);
        std::memcpy(base + second_rva, second, sizeof second);
        smt::sha256_memory(first, sizeof first, first_hash);
        smt::sha256_memory(second, sizeof second, second_hash);
        patches[0] = {first_feature, "straddles two pages", {first_rva, routine_size, first_hash}, first_rva + 4, 5,
                      {0xB8, 11, 0, 0, 0}, {0xB8, 12, 0, 0, 0}};
        patches[1] = {second_feature, "two instructions", {second_rva, routine_size, second_hash}, second_rva, 8,
                      {0xB8, 21, 0, 0, 0, 0x83, 0xC0, 1}, {0xB8, 40, 0, 0, 0, 0x83, 0xC0, 2}};
        build.code_patches = patches;
        build.code_patch_count = 2;
    }
    ~ReviewedImage() { munmap(base, 3 * page); }
    bool protections_are(int first, int second, int third) const {
        return smt::test::protection_of(base) == first && smt::test::protection_of(base + page) == second &&
               smt::test::protection_of(base + 2 * page) == third;
    }
};

void reviewed_patches_are_checked_written_and_restored() {
    ReviewedImage image;
    unsigned char* const base = image.base;
    const smt::BuildAdapter& build = image.build;
    expect(!smt::code_patches_match(base, build, both_features), "routines in non-executable memory are refused");
    mprotect(base, 3 * page, read_execute);
    expect(smt::code_patches_match(base, build, both_features), "every routine matches its reviewed bytes");
    for (const smt::CodePatch& patch : image.patches) {
        const unsigned char reviewed = base[patch.routine.rva + 12], changed = reviewed ^ 0x10;
        put_code(base + patch.routine.rva + 12, &changed, 1);
        expect(!smt::code_patches_match(base, build, patch.feature), "one changed byte outside the site refuses the feature");
        put_code(base + patch.routine.rva + 12, &reviewed, 1);
    }
    smt::BuildAdapter only_first = build;
    only_first.code_patch_count = 1;
    expect(!smt::code_patches_match(base, only_first, second_feature), "a feature without a patch on the build is refused");
    expect(smt::code_patches_match(base, only_first, first_feature), "the other feature still matches");

    expect(call(base + ReviewedImage::first_rva) == 11 && call(base + ReviewedImage::second_rva) == 22, "unpatched results");
    expect(smt::apply_code_patches(base, build, both_features), "both patches written");
    expect(image.protections_are(read_execute, read_execute, read_execute), "page protections unchanged after writing");
    expect(call(base + ReviewedImage::first_rva) == 12 && call(base + ReviewedImage::second_rva) == 42, "patched results");
    expect(!smt::code_patches_match(base, build, both_features), "a patched routine no longer reads as the reviewed one");
    const smt::PatchSites patched = smt::code_patch_sites(base, build, first_feature);
    expect(patched.patched == 1 && patched.other == 0, "the activity count sees the patched site");
    expect(smt::apply_code_patches(base, build, both_features), "writing over the after-image is a no-op");

    std::size_t ours = 0;
    const unsigned char* const second = base + ReviewedImage::second_rva;
    expect(smt::reviewed_beneath_our_patches(second, ReviewedImage::routine_size, image.second_hash, &ours) && ours == 1,
           "the patched routine is still the reviewed one beneath our patch");
    expect(smt::reviewed_beneath_our_patches(base + ReviewedImage::first_rva, ReviewedImage::routine_size, image.first_hash),
           "so is the routine whose patch straddles two pages");
    expect(smt::our_ranges_in(second, 1) == 1 && smt::our_ranges_in(second + 8, 8) == 0, "our ranges are counted by overlap");
    const unsigned char foreign = 0xCD, padding = 0xCC;
    put_code(base + ReviewedImage::second_rva + 12, &foreign, 1);
    expect(!smt::reviewed_beneath_our_patches(second, ReviewedImage::routine_size, image.second_hash),
           "a foreign byte beside our patch fails the check");
    put_code(base + ReviewedImage::second_rva + 12, &padding, 1);

    expect(smt::apply_code_patches(base, build, both_features, true), "patches restored");
    expect(image.protections_are(read_execute, read_execute, read_execute), "page protections unchanged after restoring");
    expect(smt::code_patches_match(base, build, both_features), "restored routines match their reviewed bytes");
    expect(call(base + ReviewedImage::first_rva) == 11 && call(second) == 22, "restored results");
    const smt::PatchSites restored = smt::code_patch_sites(base, build, first_feature);
    expect(restored.patched == 0 && restored.other == 1, "the activity count sees the restored site");
    expect(smt::our_ranges_in(base, 3 * page) == 0, "restored ranges are forgotten");

    mprotect(base + page, page, PROT_READ | PROT_WRITE | PROT_EXEC);
    expect(smt::apply_code_patches(base, build, first_feature) &&
               image.protections_are(read_execute, PROT_READ | PROT_WRITE | PROT_EXEC, read_execute),
           "a patch across pages of different protection leaves each page its own");
    expect(smt::apply_code_patches(base, build, first_feature, true), "the straddling patch is restored");
    mprotect(base + page, page, read_execute);

    smt::CodePatch outside[2] = {image.patches[0], image.patches[1]};
    outside[1].site = outside[1].routine.rva + ReviewedImage::routine_size - 2;
    smt::BuildAdapter misplaced = build;
    misplaced.code_patches = outside;
    expect(!smt::apply_code_patches(base, misplaced, both_features), "a site outside its routine is refused");
    smt::CodePatch wrong[2] = {image.patches[0], image.patches[1]};
    wrong[1].original[0] ^= 0xFF;
    wrong[1].patched[0] ^= 0xFF;
    smt::BuildAdapter unexpected = build;
    unexpected.code_patches = wrong;
    expect(!smt::apply_code_patches(base, unexpected, both_features), "a later patch whose site holds neither image is refused");
    expect(last_failure_mentions("neither its reviewed bytes"), "the refusal is noted");
    expect(smt::code_patches_match(base, build, both_features), "nothing of the refused set was written");
}

unsigned char* map_unwritable_code() {
    const int memory = static_cast<int>(syscall(SYS_memfd_create, "unwritable_code", 0u));
    const std::vector<unsigned char> filler(page, 0xCC);
    if (memory < 0 || write(memory, filler.data(), page) != static_cast<ssize_t>(page)) std::abort();
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/fd/%d", memory);
    const int read_only = open(path, O_RDONLY | O_CLOEXEC);
    void* placed = mmap(nullptr, page, read_execute, MAP_SHARED, read_only, 0);
    if (placed == MAP_FAILED) std::abort();
    close(read_only);
    close(memory);
    return static_cast<unsigned char*>(placed);
}

void a_failed_write_puts_back_what_was_written() {
    unsigned char* writable = map_pages(page);
    mprotect(writable, page, read_execute);
    unsigned char* unwritable = map_unwritable_code();
    const std::uint8_t before[4] = {0xCC, 0xCC, 0xCC, 0xCC}, after[4] = {0x90, 0x90, 0x90, 0x90};
    const smt::LivePatch patches[] = {{writable, 4, before, after}, {writable + 64, 4, before, after}, {unwritable, 4, before, after}};
    expect(smt::apply_live_patches(patches, 2), "the writable sites alone can be written");
    expect(smt::apply_live_patches(patches, 2, true), "and restored");
    expect(!smt::apply_live_patches(patches, 3), "a set whose last site cannot be written is refused");
    expect(last_failure_mentions("could not be written"), "the failed write is noted");
    expect(holds(writable, before, 4) && holds(writable + 64, before, 4) && holds(unwritable, before, 4),
           "the sites already written were put back");
    expect(smt::test::protection_of(writable) == read_execute && smt::test::protection_of(unwritable) == read_execute,
           "page protections unchanged after the rollback");
    expect(smt::our_ranges_in(writable, page) == 0, "a rolled-back set is not recorded");
    munmap(writable, page);
    munmap(unwritable, page);
}

void live_patch_lengths_are_limited() {
    unsigned char* code = map_pages(page);
    mprotect(code, page, read_execute);
    const std::vector<std::uint8_t> before(smt::live_patch_max_bytes + 1, 0xCC), after(smt::live_patch_max_bytes + 1, 0x90);
    smt::LivePatch patch{code, static_cast<std::uint32_t>(smt::live_patch_max_bytes), before.data(), after.data()};
    expect(smt::apply_live_patches(&patch, 1) && holds(code, after.data(), patch.length) && code[patch.length] == 0xCC,
           "a live patch of the greatest length is written, and no byte more");
    expect(smt::apply_live_patches(&patch, 1, true) && holds(code, before.data(), before.size()), "and restored");
    ++patch.length;
    expect(!smt::apply_live_patches(&patch, 1), "a longer live patch is refused");
    patch.length = 0;
    expect(!smt::apply_live_patches(&patch, 1), "an empty live patch is refused");
    patch = {nullptr, 1, before.data(), after.data()};
    expect(!smt::apply_live_patches(&patch, 1), "a live patch without an address is refused");
    expect(smt::apply_live_patches(nullptr, 0), "an empty set succeeds");
    munmap(code, page);
}

void a_written_page_of_a_file_mapping_keeps_the_routine_checkable() {
    char path[] = "./code_patch_test_XXXXXX";
    const int file = mkstemp(path);
    const std::vector<unsigned char> filler(3 * page, 0xCC);
    if (file < 0 || write(file, filler.data(), filler.size()) != static_cast<ssize_t>(filler.size())) std::abort();
    unlink(path);
    void* placed = mmap(nullptr, 3 * page, read_execute, MAP_PRIVATE, file, 0);
    if (placed == MAP_FAILED) std::abort();
    close(file);
    auto* code = static_cast<unsigned char*>(placed);
    char hash[65];
    smt::sha256_memory(code + page - 32, 64, hash);
    const std::uint8_t before = 0xCC, after = 0x90;
    const smt::LivePatch patch{code + page + 8, 1, &before, &after};
    expect(smt::apply_live_patches(&patch, 1), "a private file mapping is patched");
    expect(smt::reviewed_beneath_our_patches(code + page - 32, 64, hash), "a routine across the written page's edge is still readable");
    expect(smt::apply_live_patches(&patch, 1, true) && smt::expected_code(code + page - 32, 64, hash),
           "after the restore it passes its hash check");
    expect(!smt::executable_range(code + page, SIZE_MAX), "an endless range is not executable");
    munmap(code, 3 * page);
}

void block_every_signal() {
    sigset_t every;
    sigfillset(&every);
    pthread_sigmask(SIG_SETMASK, &every, nullptr);
}

enum class SignalMask { open, blocked };

class CodeRunner {
public:
    CodeRunner(const unsigned char* entry, SignalMask mask)
        : thread_([this, entry, mask] {
              if (mask == SignalMask::blocked) block_every_signal();
              running_ = true;
              call(entry);
              returned_ = true;
          }) {
        while (!running_.load()) std::this_thread::sleep_for(1ms);
        std::this_thread::sleep_for(20ms);
    }
    ~CodeRunner() { thread_.join(); }
    CodeRunner(const CodeRunner&) = delete;
    CodeRunner& operator=(const CodeRunner&) = delete;
    bool returned() const { return returned_.load(); }
    bool returns_soon() const {
        for (int wait = 0; wait < 2000 && !returned(); ++wait) std::this_thread::sleep_for(1ms);
        return returned();
    }

private:
    std::atomic<bool> running_{false}, returned_{false};
    std::thread thread_;
};

constexpr std::uint8_t spin_after_nop[3] = {0x90, 0xEB, 0xFE};
constexpr std::uint8_t long_nop[3] = {0x0F, 0x1F, 0x00};

struct SpinningCode {
    unsigned char* code = map_pages(page);
    SpinningCode() {
        std::memcpy(code, spin_after_nop, sizeof spin_after_nop);
        code[3] = 0xC3;
        std::memset(code + 64, 0x90, 16);
        mprotect(code, page, read_execute);
    }
    ~SpinningCode() { munmap(code, page); }
    smt::LivePatch patch_around_thread() const { return {code, 3, spin_after_nop, long_nop}; }
    smt::LivePatch patch_at_thread() const { return {code + 1, 2, spin_in_place, two_nops}; }
    void release_thread() const { put_code(code + 1, two_nops, sizeof two_nops); }
};

void a_thread_inside_a_range_blocks_the_whole_set() {
    SpinningCode spinning;
    const std::uint8_t before[2] = {0x90, 0x90}, after[2] = {0x66, 0x90};
    const smt::LivePatch set[] = {{spinning.code + 64, 2, before, after}, spinning.patch_around_thread()};
    const std::uint32_t conflicts = smt::code_patch_thread_conflicts();
    {
        CodeRunner runner(spinning.code, SignalMask::open);
        expect(!smt::apply_live_patches(set, 2), "a thread inside one range refuses the set");
        expect(smt::code_patch_thread_conflicts() == conflicts + 50, "each of the 50 tries is counted");
        expect(last_failure_mentions("a thread stayed inside a site"), "the reason is noted");
        expect(holds(spinning.code, spin_after_nop, 3) && holds(spinning.code + 64, before, 2),
               "nothing was written while the thread was inside");
        expect(smt::test::protection_of(spinning.code) == read_execute, "page protections unchanged after the refusal");
        expect(!runner.returned(), "the refused thread kept running where it was");
        spinning.release_thread();
        expect(runner.returns_soon(), "the thread leaves the range once released");
    }
    put_code(spinning.code, spin_after_nop, sizeof spin_after_nop);
    expect(smt::apply_live_patches(set, 2), "the set is written once no thread is inside");
    expect(holds(spinning.code, long_nop, 3) && holds(spinning.code + 64, after, 2), "both sites hold their patches");
    expect(smt::apply_live_patches(set, 2, true), "and is restored");
}

void a_thread_leaving_during_the_retries_lets_the_write_through() {
    SpinningCode spinning;
    const smt::LivePatch released{spinning.code + 1, 2, spin_in_place, two_nops};
    const smt::LivePatch around{spinning.code, 3, spin_after_nop, long_nop};
    const std::uint32_t conflicts = smt::code_patch_thread_conflicts();
    CodeRunner runner(spinning.code, SignalMask::open);
    std::atomic<bool> written{false};
    std::thread patches([&] { written = smt::apply_live_patches(&around, 1); });
    while (smt::code_patch_thread_conflicts() < conflicts + 3) std::this_thread::yield();
    expect(smt::apply_live_patches(&released, 1), "a second patching thread writes between the first one's tries");
    expect(runner.returns_soon(), "the released thread returns");
    patches.join();
    expect(!written, "the first set then meets bytes it does not know and is refused");
    expect(holds(spinning.code + 1, two_nops, 2), "and leaves the other patch alone");
    expect(smt::apply_live_patches(&released, 1, true), "the second patch is restored");
}

void a_thread_at_the_first_byte_runs_the_new_code() {
    SpinningCode spinning;
    const smt::LivePatch patch = spinning.patch_at_thread();
    const std::uint32_t conflicts = smt::code_patch_thread_conflicts();
    CodeRunner runner(spinning.code, SignalMask::open);
    expect(!runner.returned(), "the thread spins at the range's first byte");
    expect(smt::apply_live_patches(&patch, 1), "a thread at the first byte does not block the patch");
    expect(smt::code_patch_thread_conflicts() == conflicts, "no conflict is counted");
    expect(runner.returns_soon(), "the thread went on through the patched bytes");
    expect(smt::apply_live_patches(&patch, 1, true) && holds(spinning.code, spin_after_nop, 3), "restored");
}

struct WaitingCode {
    static constexpr std::size_t wait_syscall = 0x20;
    unsigned char* code = map_pages(page);
    std::atomic<int> word{0};

    WaitingCode() {
        const unsigned char body[] = {0x31, 0xD2, 0xBE, FUTEX_WAIT_PRIVATE, 0, 0, 0, 0x45, 0x31, 0xD2,
                                      0xB8, SYS_futex, 0, 0, 0, 0x48, 0xBF};
        const auto address = reinterpret_cast<std::uintptr_t>(&word);
        std::memset(code, 0x90, 0x80);
        std::memcpy(code, body, sizeof body);
        std::memcpy(code + sizeof body, &address, sizeof address);
        const unsigned char wait[] = {0x0F, 0x05, 0x90, 0xC3};
        std::memcpy(code + wait_syscall, wait, sizeof wait);
        mprotect(code, page, read_execute);
    }
    ~WaitingCode() { munmap(code, page); }
    void wake() {
        word = 1;
        syscall(SYS_futex, reinterpret_cast<int*>(&word), FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
    }
};

void a_sleeping_thread_that_blocks_signals_is_located() {
    WaitingCode waiting;
    const std::uint8_t away_before[2] = {0x90, 0x90}, away_after[2] = {0x66, 0x90};
    const std::uint8_t around_before[3] = {0x0F, 0x05, 0x90}, around_after[3] = {0x0F, 0x1F, 0x00};
    const smt::LivePatch away{waiting.code + 0x60, 2, away_before, away_after};
    const smt::LivePatch around{waiting.code + WaitingCode::wait_syscall, 3, around_before, around_after};
    const smt::LivePatch behind{waiting.code + WaitingCode::wait_syscall + 2, 1, around_before + 2, around_before + 2};
    CodeRunner runner(waiting.code, SignalMask::blocked);
    expect(smt::apply_live_patches(&away, 1), "a signal-blocking thread asleep elsewhere does not block the patch");
    expect(smt::platform::skipped_thread_count() == 1, "that thread was not stopped by the freeze");
    expect(smt::apply_live_patches(&away, 1, true), "nor the restore");
    const std::uint32_t conflicts = smt::code_patch_thread_conflicts();
    expect(!smt::apply_live_patches(&around, 1), "asleep inside the range, it refuses the patch");
    expect(smt::code_patch_thread_conflicts() == conflicts + 50, "and is counted");
    expect(holds(around.at, around_before, 3), "nothing was written");
    expect(smt::apply_live_patches(&behind, 1), "asleep at a range's first byte, it does not block");
    expect(smt::apply_live_patches(&behind, 1, true), "restored with the thread still asleep");
    waiting.wake();
    expect(runner.returns_soon(), "the sleeping thread returns when woken");
}

void a_running_thread_that_blocks_signals_is_never_guessed_about() {
    SpinningCode spinning;
    const std::uint8_t before[2] = {0x90, 0x90}, after[2] = {0x66, 0x90};
    const smt::LivePatch away{spinning.code + 64, 2, before, after};
    const std::uint32_t conflicts = smt::code_patch_thread_conflicts();
    {
        CodeRunner runner(spinning.code, SignalMask::blocked);
        expect(!smt::apply_live_patches(&away, 1), "a running thread that cannot be stopped refuses the patch wherever it is");
        expect(smt::code_patch_thread_conflicts() > conflicts, "and counts as a conflict");
        expect(last_failure_mentions("blocks the stop signal"), "the reason is noted");
        expect(holds(away.at, before, 2), "nothing was written");
        spinning.release_thread();
        expect(runner.returns_soon(), "the thread leaves once released");
    }
    expect(smt::apply_live_patches(&away, 1), "with that thread gone the patch is written");
    expect(smt::apply_live_patches(&away, 1, true), "and restored");
}

void threads_running_the_routine_never_see_half_a_patch() {
    unsigned char* code = map_pages(page);
    const std::uint8_t before[8] = {0xB8, 21, 0, 0, 0, 0x83, 0xC0, 1}, after[8] = {0xB8, 40, 0, 0, 0, 0x83, 0xC0, 2};
    std::memcpy(code, before, sizeof before);
    code[8] = 0xC3;
    mprotect(code, page, read_execute);
    std::atomic<bool> stop{false};
    std::atomic<std::uint64_t> wrong{0}, calls{0};
    std::vector<std::thread> callers;
    for (int caller = 0; caller < 6; ++caller)
        callers.emplace_back([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                const int result = call(code);
                if (result != 22 && result != 42) wrong.fetch_add(1);
                calls.fetch_add(1, std::memory_order_relaxed);
            }
        });
    while (calls.load() < 10000) std::this_thread::sleep_for(1ms);
    const smt::LivePatch patch{code, 8, before, after};
    int switched = 0;
    for (int round = 0; round < 200; ++round) switched += smt::apply_live_patches(&patch, 1, round % 2 == 1);
    stop = true;
    for (std::thread& caller : callers) caller.join();
    expect(switched == 200, "200 writes and restores while six threads run the routine");
    expect(wrong.load() == 0, "every call returned the old or the new result");
    munmap(code, page);
}

void two_threads_patch_at_once() {
    unsigned char* code = map_pages(page);
    mprotect(code, page, read_execute);
    static constexpr std::uint8_t before = 0xCC, after = 0x90;
    std::atomic<int> done{0};
    std::vector<std::thread> patchers;
    for (std::size_t index = 0; index < 2; ++index)
        patchers.emplace_back([&, index] {
            const smt::LivePatch patch{code + index * 32, 1, &before, &after};
            for (int round = 0; round < 100; ++round) done += smt::apply_live_patches(&patch, 1, round % 2 == 1);
        });
    for (std::thread& patcher : patchers) patcher.join();
    expect(done.load() == 200, "two threads patching different sites at once both succeed");
    expect(smt::our_ranges_in(code, page) == 0, "and leave no range recorded");
    munmap(code, page);
}
}

int main() {
    smt::failure_note = &remember_failure;
    reviewed_patches_are_checked_written_and_restored();
    a_failed_write_puts_back_what_was_written();
    live_patch_lengths_are_limited();
    a_written_page_of_a_file_mapping_keeps_the_routine_checkable();
    a_thread_inside_a_range_blocks_the_whole_set();
    a_thread_leaving_during_the_retries_lets_the_write_through();
    a_thread_at_the_first_byte_runs_the_new_code();
    a_sleeping_thread_that_blocks_signals_is_located();
    a_running_thread_that_blocks_signals_is_never_guessed_about();
    threads_running_the_routine_never_see_half_a_patch();
    two_threads_patch_at_once();
    return smt::test::finish("code_patch_test");
}
