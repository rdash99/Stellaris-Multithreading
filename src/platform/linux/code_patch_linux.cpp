#include "code_patch.hpp"
#include "build_guard.hpp"
#include "platform/linux/code_write.hpp"
#include "platform/linux/thread_freeze.hpp"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <mutex>
#include <shared_mutex>
#include <string_view>
#include <unistd.h>
#include <vector>

namespace smt {
namespace {
constexpr int write_attempts = 50;
constexpr int slow_freeze_failures_allowed = 3;
constexpr long retry_pause_ns = 1000000;
constexpr platform::FreezeOptions patch_freeze_options{2000, 2000, true};

std::atomic<std::uint32_t> thread_conflicts{0};

struct Written {
    std::uintptr_t at = 0;
    std::uint32_t length = 0;
    std::uint8_t original[live_patch_max_bytes]{}, patched[live_patch_max_bytes]{};
};
std::shared_mutex ranges_lock;
std::vector<Written> our_ranges;

void note_written(const LivePatch* patches, std::size_t count, bool restore) noexcept {
    std::unique_lock guard(ranges_lock);
    for (std::size_t i = 0; i < count; ++i) {
        const auto at = reinterpret_cast<std::uintptr_t>(patches[i].at);
        const auto same = std::find_if(our_ranges.begin(), our_ranges.end(),
                                       [at](const Written& range) { return range.at == at; });
        if (restore) {
            if (same != our_ranges.end()) our_ranges.erase(same);
            continue;
        }
        Written record;
        record.at = at;
        record.length = patches[i].length;
        std::memcpy(record.original, patches[i].original, patches[i].length);
        std::memcpy(record.patched, patches[i].patched, patches[i].length);
        if (same != our_ranges.end()) {
            *same = record;
            continue;
        }
        try {
            our_ranges.push_back(record);
        } catch (...) {}
    }
}

bool requested(const CodePatch& patch, std::uint64_t features) noexcept { return (patch.feature & features) != 0; }

bool site_in_routine(const CodePatch& patch) noexcept {
    return patch.length > 0 && patch.length <= code_patch_max_bytes && patch.routine.size &&
           patch.site >= patch.routine.rva && patch.site - patch.routine.rva <= patch.routine.size - patch.length;
}

const std::uint8_t* image_before(const LivePatch& patch, bool restore) noexcept {
    return restore ? patch.patched : patch.original;
}

const std::uint8_t* image_after(const LivePatch& patch, bool restore) noexcept {
    return restore ? patch.original : patch.patched;
}

bool strictly_inside_a_site(std::uintptr_t instruction_pointer, const LivePatch* patches, std::size_t count) noexcept {
    for (std::size_t i = 0; i < count; ++i) {
        const auto begin = reinterpret_cast<std::uintptr_t>(patches[i].at);
        if (instruction_pointer > begin && instruction_pointer < begin + patches[i].length) return true;
    }
    return false;
}

enum class SkippedThreadState { exited, asleep, unknown };
struct SkippedThread {
    SkippedThreadState state = SkippedThreadState::unknown;
    std::uintptr_t instruction_pointer = 0;
};

SkippedThread locate_skipped_thread(pid_t thread_id) noexcept {
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/task/%d/syscall", static_cast<int>(thread_id));
    const int descriptor = ::open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return {errno == ENOENT ? SkippedThreadState::exited : SkippedThreadState::unknown, 0};
    char text[256];
    ssize_t got;
    do got = ::read(descriptor, text, sizeof text);
    while (got < 0 && errno == EINTR);
    const bool exited = got < 0 && errno == ESRCH;
    ::close(descriptor);
    if (exited) return {SkippedThreadState::exited, 0};
    if (got <= 0) return {};
    std::string_view line(text, static_cast<std::size_t>(got));
    if (line.back() != '\n') return {};
    line.remove_suffix(1);
    const std::size_t last_field = line.rfind(" 0x");
    if (last_field == std::string_view::npos) return {};
    const std::string_view digits = line.substr(last_field + 3);
    SkippedThread thread;
    const auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), thread.instruction_pointer, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size()) return {};
    thread.state = SkippedThreadState::asleep;
    return thread;
}

enum class SiteOccupancy { clear, thread_inside, thread_unlocatable };

SiteOccupancy occupancy_of_sites(const LivePatch* patches, std::size_t count) noexcept {
    for (std::size_t i = 0; i < platform::frozen_thread_count(); ++i)
        if (strictly_inside_a_site(platform::frozen_thread(i).instruction_pointer, patches, count))
            return SiteOccupancy::thread_inside;
    for (std::size_t i = 0; i < platform::skipped_thread_count(); ++i) {
        const SkippedThread thread = locate_skipped_thread(platform::skipped_thread(i));
        if (thread.state == SkippedThreadState::unknown) return SiteOccupancy::thread_unlocatable;
        if (thread.state == SkippedThreadState::asleep &&
            strictly_inside_a_site(thread.instruction_pointer, patches, count))
            return SiteOccupancy::thread_inside;
    }
    return SiteOccupancy::clear;
}

enum class WriteOutcome { written, sites_occupied, unexpected_bytes, write_failed };
struct WriteAttempt {
    WriteOutcome outcome = WriteOutcome::written;
    const void* failed_at = nullptr;
    SiteOccupancy occupancy = SiteOccupancy::clear;
};

WriteAttempt write_sites_with_threads_frozen(const LivePatch* patches, std::size_t count, bool restore) noexcept {
    for (std::size_t i = 0; i < count; ++i)
        if (std::memcmp(patches[i].at, image_before(patches[i], restore), patches[i].length) != 0 &&
            std::memcmp(patches[i].at, image_after(patches[i], restore), patches[i].length) != 0)
            return {WriteOutcome::unexpected_bytes, patches[i].at};
    const SiteOccupancy occupancy = occupancy_of_sites(patches, count);
    if (occupancy != SiteOccupancy::clear) return {WriteOutcome::sites_occupied, patches[0].at, occupancy};
    for (std::size_t i = 0; i < count; ++i) {
        if (platform::write_code(patches[i].at, image_after(patches[i], restore), patches[i].length).written) continue;
        for (std::size_t back = 0; back <= i; ++back)
            platform::write_code(patches[back].at, image_before(patches[back], restore), patches[back].length);
        return {WriteOutcome::write_failed, patches[i].at};
    }
    return {};
}

bool freeze_failure_is_transient(platform::FreezeStatus status) noexcept {
    switch (status) {
    case platform::FreezeStatus::already_frozen:
    case platform::FreezeStatus::thread_did_not_stop:
    case platform::FreezeStatus::thread_blocks_signal:
    case platform::FreezeStatus::threads_kept_appearing:
    case platform::FreezeStatus::previous_threads_still_parked: return true;
    default: return false;
    }
}

void pause_before_retry() noexcept {
    timespec remaining{0, retry_pause_ns};
    while (::nanosleep(&remaining, &remaining) != 0 && errno == EINTR) {}
}

void note_freeze_failure(const void* address, platform::FreezeStatus status) noexcept {
    char reason[160];
    std::snprintf(reason, sizeof reason, "the other threads could not be suspended (%s)",
                  platform::freeze_status_name(status));
    note_failure("live patch", address, reason);
}
}

bool code_patches_match(const unsigned char* base, const BuildAdapter& build, std::uint64_t features) noexcept {
    for (std::size_t i = 0; i < build.code_patch_count; ++i) {
        const auto& patch = build.code_patches[i];
        if (!requested(patch, features)) continue;
        if (!site_in_routine(patch) || !expected_code(base + patch.routine.rva, patch.routine.size, patch.routine.sha256))
            return false;
        if (std::memcmp(base + patch.site, patch.original, patch.length) != 0) {
            note_failure("code patch", base + patch.site, "the site does not hold its reviewed bytes");
            return false;
        }
    }
    for (std::uint64_t bit = 1; bit; bit <<= 1) {
        if (!(features & bit)) continue;
        bool listed = false;
        for (std::size_t i = 0; i < build.code_patch_count; ++i) listed |= (build.code_patches[i].feature == bit);
        if (!listed) {
            note_failure("code patch", nullptr, "a requested feature has no patch on this build");
            return false;
        }
    }
    return true;
}

bool apply_live_patches(const LivePatch* patches, std::size_t count, bool restore) noexcept {
    for (std::size_t i = 0; i < count; ++i)
        if (!patches[i].at || !patches[i].length || patches[i].length > live_patch_max_bytes) return false;
    if (!count) return true;
    int slow_freeze_failures = 0;
    platform::FreezeStatus freeze_status = platform::FreezeStatus::frozen;
    WriteAttempt attempt;
    for (int tries = 0; tries < write_attempts; ++tries) {
        {
            platform::ThreadFreeze others(patch_freeze_options);
            freeze_status = others.status();
            if (others.frozen()) attempt = write_sites_with_threads_frozen(patches, count, restore);
        }
        if (freeze_status != platform::FreezeStatus::frozen) {
            if (freeze_status != platform::FreezeStatus::already_frozen) ++slow_freeze_failures;
            if (!freeze_failure_is_transient(freeze_status) || slow_freeze_failures == slow_freeze_failures_allowed) break;
        } else if (attempt.outcome == WriteOutcome::written) {
            note_written(patches, count, restore);
            return true;
        } else if (attempt.outcome == WriteOutcome::sites_occupied) {
            thread_conflicts.fetch_add(1, std::memory_order_relaxed);
        } else {
            break;
        }
        pause_before_retry();
    }
    if (restore) return false;
    if (freeze_status != platform::FreezeStatus::frozen)
        note_freeze_failure(patches[0].at, freeze_status);
    else if (attempt.outcome == WriteOutcome::unexpected_bytes)
        note_failure("live patch", attempt.failed_at,
                     "the site holds neither its reviewed bytes nor the patch (another feature wrote there first?)");
    else if (attempt.outcome == WriteOutcome::write_failed)
        note_failure("live patch", attempt.failed_at, "the code could not be written");
    else if (attempt.occupancy == SiteOccupancy::thread_unlocatable)
        note_failure("live patch", attempt.failed_at,
                     "a thread that blocks the stop signal kept running, so it could be inside a site, through 50 tries");
    else
        note_failure("live patch", attempt.failed_at, "a thread stayed inside a site through 50 tries");
    return false;
}

bool apply_code_patches(unsigned char* base, const BuildAdapter& build, std::uint64_t features, bool restore) noexcept {
    std::vector<LivePatch> chosen;
    for (std::size_t i = 0; i < build.code_patch_count; ++i) {
        const auto& patch = build.code_patches[i];
        if (!requested(patch, features)) continue;
        if (!site_in_routine(patch)) {
            if (!restore) note_failure("code patch", base + patch.site, "the site lies outside its routine");
            return false;
        }
        chosen.push_back({base + patch.site, patch.length, patch.original, patch.patched});
    }
    return apply_live_patches(chosen.data(), chosen.size(), restore);
}

std::uint32_t code_patch_thread_conflicts() noexcept { return thread_conflicts.load(std::memory_order_relaxed); }

PatchSites code_patch_sites(const unsigned char* base, const BuildAdapter& build, std::uint64_t feature) noexcept {
    PatchSites sites;
    for (std::size_t i = 0; i < build.code_patch_count; ++i) {
        const auto& patch = build.code_patches[i];
        if (patch.feature != feature || !site_in_routine(patch)) continue;
        if (std::memcmp(base + patch.site, patch.patched, patch.length) == 0) ++sites.patched;
        else ++sites.other;
    }
    return sites;
}

bool reviewed_beneath_our_patches(const void* address, std::size_t size, const char* digest, std::size_t* ours) noexcept {
    if (ours) *ours = 0;
    if (!size || !digest || !executable_range(address, size)) return false;
    const auto begin = reinterpret_cast<std::uintptr_t>(address), end = begin + size;
    const auto* code = static_cast<const std::uint8_t*>(address);
    std::vector<std::uint8_t> reviewed;
    std::size_t inside = 0;
    bool foreign = false;
    {
        std::shared_lock guard(ranges_lock);
        try {
            for (const Written& range : our_ranges) {
                const std::uintptr_t from = std::max(range.at, begin), to = std::min(range.at + range.length, end);
                if (from >= to) continue;
                const auto* at = reinterpret_cast<const std::uint8_t*>(range.at);
                if (!executable_range(at, range.length) || std::memcmp(at, range.patched, range.length) != 0) {
                    foreign = true;
                    break;
                }
                if (reviewed.empty()) reviewed.assign(code, code + size);
                std::memcpy(reviewed.data() + (from - begin), range.original + (from - range.at), to - from);
                ++inside;
            }
        } catch (...) {
            foreign = true;
        }
    }
    if (ours) *ours = inside;
    char hex[65];
    return !foreign && sha256_memory(inside ? reviewed.data() : code, size, hex) && std::strcmp(hex, digest) == 0;
}

std::size_t our_ranges_in(const void* address, std::size_t size) noexcept {
    const auto begin = reinterpret_cast<std::uintptr_t>(address), end = begin + size;
    std::shared_lock guard(ranges_lock);
    return static_cast<std::size_t>(std::count_if(our_ranges.begin(), our_ranges.end(), [=](const Written& range) {
        return range.at < end && begin < range.at + range.length;
    }));
}
}
