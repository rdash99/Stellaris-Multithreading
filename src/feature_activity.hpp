#pragma once
#include "smt_api.hpp"
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#if defined(_WIN32)
#include <intrin.h>
#endif

// The per-feature activity summary: what each active feature did, so a run's stellaris_mt.log shows that the feature
// worked and not only that its bit was set.
//
// A feature declares one counter at namespace scope in its own .cpp, which registers itself when the DLL loads:
//   smt::ActivityCounter activity_flag_simd{"flag_simd", smt::flag_simd,
//       {{smt::activity_work, "scans"}, {smt::activity_declined, "short array"}}};
// and counts on its hot path with `activity_flag_simd.add(0)` (slot 0, +1) or `.add(1, n)`. A slot is either work the
// feature did (a hit, a skip, a cached answer, a batch, a deferred item) or a chance it declined, with the reason as its
// label. A feature that already keeps its own totals passes a reader as the fourth argument instead of counting twice.
//
// Counting needs only this header: the registry head is an inline variable, so a feature's .cpp gains no link
// dependency. The summary itself (feature_activity.cpp) runs on one thread and writes, every 30 game days, one line per
// counter whose bit is active:
//   activity <name> days <first>-<last> (<days>): <work label> <n>, ...; other: <label> <n>, ...;
//   declined: <label> <n> (<p>%), ...
// with "NO WORK" after the colon when every work slot stayed 0, and one line naming each active bit with no counter.
namespace smt {
constexpr std::size_t activity_slots = 8;    // slots per counter; one shard holds them in one cache line
constexpr std::size_t activity_shards = 64;  // per-thread shards, so threads do not share a counter's cache line
constexpr std::size_t activity_watches = 2;  // detours one counter can watch

// work: the job the feature exists to do (a hit, a skip, a cached answer, a batch, a deferred item).
// declined: a chance it let pass to the engine, labelled with the reason.
// other: a chance it took that saved nothing by itself (a cache miss that fills the cache). Counted in the shares,
// never as work.
// in_place, missing: a state read now and printed as it is, not as the window's change ("now"): for a feature whose
// work happens in engine code it rewrote (a patch site, a full-replacement detour, a tuned define), what is still in
// place, and what is not. in_place counts as work (0 reads NO WORK); missing is a decline without a share.
enum class ActivityKind : std::uint8_t { unused = 0, work = 1, declined = 2, other = 3, in_place = 4, missing = 5 };
inline constexpr ActivityKind activity_work = ActivityKind::work;
inline constexpr ActivityKind activity_declined = ActivityKind::declined;
inline constexpr ActivityKind activity_other = ActivityKind::other;
inline constexpr ActivityKind activity_in_place = ActivityKind::in_place;
inline constexpr ActivityKind activity_missing = ActivityKind::missing;

struct ActivitySlot {
    ActivityKind kind = ActivityKind::unused;
    const char* label = nullptr;
};

// Fills the feature's cumulative totals since the process started, one per declared slot (the rest stay 0); an
// in_place or missing slot gets its value now.
using ActivityReader = void (*)(std::uint64_t (&totals)[activity_slots]) noexcept;

// The shard of the calling thread: its id from the thread environment block (x64: gs:[0x48]), which Windows hands out
// in steps of 4. Threads that land on one shard share it; an add that races another there may be lost, which the
// summary accepts in exchange for an add without a locked instruction.
#if defined(_WIN32)
inline std::size_t activity_shard() noexcept {
    return (static_cast<std::size_t>(__readgsqword(0x48)) >> 2) & (activity_shards - 1);
}
#else
inline std::size_t activity_shard() noexcept {
    std::uintptr_t thread_pointer;
    __asm__("mov %%fs:0, %0" : "=r"(thread_pointer));
    return static_cast<std::size_t>(((thread_pointer >> 12) * 0x9e3779b97f4a7c15ull) >> 58) & (activity_shards - 1);
}
#endif

class ActivityCounter;
// Every counter registered so far, newest first. Constant-initialized, so a counter in any translation unit may
// register itself during the DLL's static initialization.
inline std::atomic<ActivityCounter*> activity_registry{nullptr};

class ActivityCounter {
public:
    ActivityCounter(const char* name, FeatureSet feature, std::initializer_list<ActivitySlot> slots,
                    ActivityReader read = nullptr) noexcept
        : name_(name), feature_(feature), read_(read) {
        std::size_t i = 0;
        for (const ActivitySlot& slot : slots) {
            if (i == activity_slots) break;
            slots_[i++] = slot;
        }
        ActivityCounter* head = activity_registry.load(std::memory_order_relaxed);
        do next_ = head;
        while (!activity_registry.compare_exchange_weak(head, this, std::memory_order_release, std::memory_order_relaxed));
    }
    ActivityCounter(const ActivityCounter&) = delete;
    ActivityCounter& operator=(const ActivityCounter&) = delete;

    // Counts `n` in `slot` (its position in the declared list). Relaxed and without a locked instruction.
    void add(std::size_t slot, std::uint64_t n = 1) noexcept {
        std::atomic<std::uint64_t>& cell = shards_[activity_shard()].value[slot & (activity_slots - 1)];
        cell.store(cell.load(std::memory_order_relaxed) + n, std::memory_order_relaxed);
    }

    // Watches a detour: at each summary, in_place `slot` reads 1 while `routine`'s entry still jumps to `detour` (through
    // the detour library's relay), else 0. The evidence for a hook that answers every call and counts none on its hot
    // path. Call before the hooks are enabled; up to `activity_watches` per counter, later ones are ignored.
    void watch(std::size_t slot, const void* routine, const void* detour) noexcept {
        for (Watch& w : watches_) {
            if (w.routine.load(std::memory_order_relaxed)) continue;
            w.slot = slot & (activity_slots - 1);
            w.detour.store(detour, std::memory_order_relaxed);
            w.routine.store(routine, std::memory_order_release);
            return;
        }
    }

    // The cumulative totals: the shards summed, plus the reader's totals (a feature may count some slots and read
    // others), plus each watched detour's state (feature_activity.cpp).
    void totals(std::uint64_t (&out)[activity_slots]) const noexcept;

    const char* name() const noexcept { return name_; }
    FeatureSet feature() const noexcept { return feature_; }
    const ActivitySlot& slot(std::size_t s) const noexcept { return slots_[s]; }
    ActivityCounter* next() const noexcept { return next_; }

    // The summary's own state for this counter: the totals at the start of its window. Touched only by the summary.
    std::uint64_t window_base[activity_slots]{};

private:
    struct alignas(64) Shard {
        std::atomic<std::uint64_t> value[activity_slots];
    };
    struct Watch {
        std::size_t slot = 0;
        std::atomic<const void*> routine{nullptr}, detour{nullptr};
    };
    const char* name_;
    FeatureSet feature_;
    ActivityReader read_;
    ActivitySlot slots_[activity_slots]{};
    ActivityCounter* next_ = nullptr;
    Watch watches_[activity_watches]{};
    Shard shards_[activity_shards]{};
};

// Where the jumps at `code` lead, following what a detour library writes at a routine's entry and in its relay: jmp
// rel8, jmp rel32 and jmp [rip+disp32]; at most four hops. `code` itself when it starts with none of them.
const void* jump_destination(const void* code) noexcept;

// The 30-day summary. One instance, ticked from one thread at a time.
using ActivityLineSink = void (*)(const char* line) noexcept;

class ActivitySummary {
public:
    static constexpr std::int32_t window_days = 30;
    // `day` is the game's day (engine_day; -1 without a game), `active` the features running now. When a window of 30
    // days closed, writes its lines through `write` and returns true. A day below the window's start (another game,
    // or a load) starts a new window without writing.
    bool tick(std::int32_t day, FeatureSet active, ActivityLineSink write) noexcept;
    // The line written once when the summary starts: how many active features have a counter, and which do not.
    static void start_line(FeatureSet active, char* line, std::size_t size) noexcept;
    // One counter's line for the window from `base` to `now`; false when the counter declares no slot. Each group is
    // written only when the counter declares a slot of it.
    static bool counter_line(const ActivityCounter& counter, const std::uint64_t (&base)[activity_slots],
                             const std::uint64_t (&now)[activity_slots], std::int32_t first_day, std::int32_t last_day,
                             char* line, std::size_t size) noexcept;

private:
    std::int32_t start_ = -1;
};
}
