#include "platform/linux/thread_freeze.hpp"
#include <atomic>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

namespace smt::platform {
namespace {
enum SlotState : std::uint32_t {
    slot_signalled,
    slot_claimed,
    slot_parked,
    slot_resumed,
    slot_abandoned,
    slot_gone,
    slot_skipped,
};

struct ThreadSlot {
    std::atomic<pid_t> thread_id{0};
    std::atomic<std::uint32_t> state{slot_resumed};
    std::atomic<std::uint64_t> session{0};
    std::atomic<std::uintptr_t> reported_ip{0};
    std::atomic<std::uintptr_t> wanted_ip{0};
};

static_assert(std::atomic<std::uint32_t>::is_always_lock_free && sizeof(std::atomic<std::uint32_t>) == 4);
static_assert(std::atomic<std::uint64_t>::is_always_lock_free && std::atomic<std::uintptr_t>::is_always_lock_free);

constexpr int most_listing_passes = 32;
constexpr long nanoseconds_per_millisecond = 1000000;
constexpr long stopper_poll_ns = 1 * nanoseconds_per_millisecond;
constexpr long handler_poll_ns = 50 * nanoseconds_per_millisecond;
constexpr std::int64_t liveness_check_interval_ns = 5 * nanoseconds_per_millisecond;
constexpr int handler_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;

ThreadSlot slots[freeze_thread_capacity];
std::int64_t signalled_at_ns[freeze_thread_capacity];
std::atomic<std::size_t> slot_count{0};
std::atomic<std::uint32_t> progress_word{0};
std::atomic<std::uint32_t> release_word{0};
std::atomic<std::uint64_t> released_session{0};
std::uint64_t current_session = 0;
std::atomic<bool> freeze_busy{false};
bool frozen_now = false;
FreezeOptions active_options;

std::size_t parked_slots[freeze_thread_capacity];
std::size_t parked_count = 0;
pid_t skipped_ids[freeze_thread_capacity];
std::size_t skipped_count = 0;
pid_t failed_thread = 0;

std::atomic<int> installed_signal{0};
int requested_signal = 0;
struct sigaction previous_action {};

std::uint32_t* futex_word(std::atomic<std::uint32_t>& word) noexcept {
    return reinterpret_cast<std::uint32_t*>(&word);
}

void futex_wait(std::atomic<std::uint32_t>& word, std::uint32_t expected, long timeout_ns) noexcept {
    timespec timeout{0, timeout_ns};
    ::syscall(SYS_futex, futex_word(word), FUTEX_WAIT_PRIVATE, expected, &timeout, nullptr, 0);
}

void futex_wake_all(std::atomic<std::uint32_t>& word) noexcept {
    ::syscall(SYS_futex, futex_word(word), FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

void announce_progress() noexcept {
    progress_word.fetch_add(1, std::memory_order_release);
    futex_wake_all(progress_word);
}

pid_t current_thread_id() noexcept { return static_cast<pid_t>(::syscall(SYS_gettid)); }

std::int64_t monotonic_ns() noexcept {
    timespec now{};
    ::clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<std::int64_t>(now.tv_sec) * 1000000000 + now.tv_nsec;
}

bool sent_by_this_process(const siginfo_t* info) noexcept {
    return info && info->si_code == SI_TKILL && info->si_pid == ::getpid();
}

ThreadSlot* signalled_slot_of(pid_t thread_id) noexcept {
    const std::size_t count = slot_count.load(std::memory_order_acquire);
    for (std::size_t index = 0; index < count; ++index) {
        ThreadSlot& slot = slots[index];
        if (slot.thread_id.load(std::memory_order_relaxed) == thread_id &&
            slot.state.load(std::memory_order_acquire) == slot_signalled)
            return &slot;
    }
    return nullptr;
}

void park_until_released(ThreadSlot& slot, ucontext_t* context) noexcept {
    std::uint32_t expected = slot_signalled;
    if (!slot.state.compare_exchange_strong(expected, slot_claimed, std::memory_order_acq_rel)) return;
    const std::uint64_t session = slot.session.load(std::memory_order_relaxed);
    const std::uintptr_t interrupted_ip = static_cast<std::uintptr_t>(context->uc_mcontext.gregs[REG_RIP]);
    slot.reported_ip.store(interrupted_ip, std::memory_order_relaxed);
    slot.wanted_ip.store(interrupted_ip, std::memory_order_relaxed);
    slot.state.store(slot_parked, std::memory_order_release);
    announce_progress();
    for (;;) {
        const std::uint32_t seen = release_word.load(std::memory_order_acquire);
        if (released_session.load(std::memory_order_acquire) >= session) break;
        futex_wait(release_word, seen, handler_poll_ns);
    }
    const std::uintptr_t wanted_ip = slot.wanted_ip.load(std::memory_order_acquire);
    if (wanted_ip != interrupted_ip) context->uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(wanted_ip);
    slot.state.store(slot_resumed, std::memory_order_release);
    announce_progress();
}

void chain_to_previous_handler(int signal_number, siginfo_t* info, void* context) noexcept {
    if (previous_action.sa_flags & SA_SIGINFO) {
        if (previous_action.sa_sigaction) previous_action.sa_sigaction(signal_number, info, context);
        return;
    }
    if (previous_action.sa_handler == SIG_DFL || previous_action.sa_handler == SIG_IGN) return;
    previous_action.sa_handler(signal_number);
}

void freeze_signal_handler(int signal_number, siginfo_t* info, void* context) noexcept {
    const int saved_errno = errno;
    if (sent_by_this_process(info)) {
        if (ThreadSlot* slot = signalled_slot_of(current_thread_id()))
            park_until_released(*slot, static_cast<ucontext_t*>(context));
    } else {
        chain_to_previous_handler(signal_number, info, context);
    }
    errno = saved_errno;
}

bool realtime_signal(int signal_number) noexcept { return signal_number >= SIGRTMIN && signal_number <= SIGRTMAX; }

bool signal_unclaimed(int signal_number) noexcept {
    struct sigaction current {};
    if (::sigaction(signal_number, nullptr, &current) != 0) return false;
    return !(current.sa_flags & SA_SIGINFO) && current.sa_handler == SIG_DFL;
}

int pick_unclaimed_realtime_signal() noexcept {
    for (int signal_number = SIGRTMAX - 2; signal_number >= SIGRTMIN + 2; --signal_number)
        if (signal_unclaimed(signal_number)) return signal_number;
    return 0;
}

bool our_handler_installed(int signal_number) noexcept {
    struct sigaction current {};
    return ::sigaction(signal_number, nullptr, &current) == 0 && (current.sa_flags & SA_SIGINFO) &&
           current.sa_sigaction == freeze_signal_handler;
}

FreezeStatus ensure_handler_installed() noexcept {
    const int installed = installed_signal.load(std::memory_order_acquire);
    if (installed != 0)
        return our_handler_installed(installed) ? FreezeStatus::frozen : FreezeStatus::signal_handler_replaced;
    const int signal_number = requested_signal != 0 ? requested_signal : pick_unclaimed_realtime_signal();
    if (signal_number == 0) return FreezeStatus::signal_unavailable;
    if (::sigaction(signal_number, nullptr, &previous_action) != 0) return FreezeStatus::signal_unavailable;
    struct sigaction action {};
    action.sa_sigaction = freeze_signal_handler;
    action.sa_flags = handler_flags;
    sigfillset(&action.sa_mask);
    if (::sigaction(signal_number, &action, nullptr) != 0) return FreezeStatus::signal_unavailable;
    installed_signal.store(signal_number, std::memory_order_release);
    return FreezeStatus::frozen;
}

template <std::size_t Size> void write_task_path(char (&path)[Size], pid_t thread_id, const char* leaf) noexcept {
    constexpr char prefix[] = "/proc/self/task/";
    char digits[16];
    std::size_t digit_count = 0;
    unsigned value = static_cast<unsigned>(thread_id);
    do {
        digits[digit_count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value != 0 && digit_count < sizeof digits);
    std::size_t length = 0;
    for (std::size_t index = 0; prefix[index] && length + 1 < Size; ++index) path[length++] = prefix[index];
    while (digit_count > 0 && length + 1 < Size) path[length++] = digits[--digit_count];
    if (length + 1 < Size) path[length++] = '/';
    for (std::size_t index = 0; leaf[index] && length + 1 < Size; ++index) path[length++] = leaf[index];
    path[length] = '\0';
}

ssize_t read_small_file(const char* path, char* into, std::size_t capacity) noexcept {
    const int descriptor = ::open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return -1;
    std::size_t filled = 0;
    while (filled + 1 < capacity) {
        const ssize_t got = ::read(descriptor, into + filled, capacity - 1 - filled);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        filled += static_cast<std::size_t>(got);
    }
    ::close(descriptor);
    into[filled] = '\0';
    return static_cast<ssize_t>(filled);
}

bool thread_blocks_signal(pid_t thread_id, int signal_number) noexcept {
    char path[64];
    write_task_path(path, thread_id, "status");
    char text[4096];
    if (read_small_file(path, text, sizeof text) <= 0) return false;
    const char* line = std::strstr(text, "\nSigBlk:");
    if (!line) return false;
    const char* cursor = line + 8;
    while (*cursor == ' ' || *cursor == '\t') ++cursor;
    std::uint64_t mask = 0;
    for (;; ++cursor) {
        const char digit = *cursor;
        if (digit >= '0' && digit <= '9') mask = (mask << 4) | static_cast<std::uint64_t>(digit - '0');
        else if (digit >= 'a' && digit <= 'f') mask = (mask << 4) | static_cast<std::uint64_t>(digit - 'a' + 10);
        else break;
    }
    return (mask >> (signal_number - 1)) & 1;
}

bool thread_has_exited(pid_t process_id, pid_t thread_id) noexcept {
    if (::syscall(SYS_tgkill, process_id, thread_id, 0) != 0 && errno == ESRCH) return true;
    char path[64];
    write_task_path(path, thread_id, "stat");
    char text[512];
    if (read_small_file(path, text, sizeof text) < 0) return errno == ENOENT || errno == ESRCH;
    const char* name_end = std::strrchr(text, ')');
    if (!name_end || name_end[1] != ' ') return false;
    return name_end[2] == 'Z' || name_end[2] == 'X';
}

bool thread_known(pid_t thread_id) noexcept {
    const std::size_t count = slot_count.load(std::memory_order_relaxed);
    for (std::size_t index = 0; index < count; ++index)
        if (slots[index].thread_id.load(std::memory_order_relaxed) == thread_id) return true;
    return false;
}

bool parse_thread_id(const char* name, pid_t& thread_id) noexcept {
    if (*name < '0' || *name > '9') return false;
    long value = 0;
    for (; *name; ++name) {
        if (*name < '0' || *name > '9') return false;
        value = value * 10 + (*name - '0');
        if (value > INT_MAX) return false;
    }
    thread_id = static_cast<pid_t>(value);
    return true;
}

ThreadSlot& append_signalled_slot(pid_t thread_id) noexcept {
    const std::size_t index = slot_count.load(std::memory_order_relaxed);
    ThreadSlot& slot = slots[index];
    slot.thread_id.store(thread_id, std::memory_order_relaxed);
    slot.session.store(current_session, std::memory_order_relaxed);
    slot.reported_ip.store(0, std::memory_order_relaxed);
    slot.wanted_ip.store(0, std::memory_order_relaxed);
    signalled_at_ns[index] = monotonic_ns();
    slot.state.store(slot_signalled, std::memory_order_release);
    slot_count.store(index + 1, std::memory_order_release);
    return slot;
}

struct ListingContext {
    pid_t self = 0;
    pid_t process = 0;
    int signal_number = 0;
    const FreezeOptions* options = nullptr;
};

FreezeStatus signal_thread(const ListingContext& listing, pid_t thread_id) noexcept {
    if (thread_id == listing.self || thread_known(thread_id)) return FreezeStatus::frozen;
    if (slot_count.load(std::memory_order_relaxed) == freeze_thread_capacity) {
        failed_thread = thread_id;
        return FreezeStatus::too_many_threads;
    }
    ThreadSlot& slot = append_signalled_slot(thread_id);
    if (::syscall(SYS_tgkill, listing.process, thread_id, listing.signal_number) == 0) return FreezeStatus::frozen;
    std::uint32_t expected = slot_signalled;
    if (errno == ESRCH) {
        slot.state.compare_exchange_strong(expected, slot_gone, std::memory_order_acq_rel);
        return FreezeStatus::frozen;
    }
    slot.state.compare_exchange_strong(expected, slot_abandoned, std::memory_order_acq_rel);
    failed_thread = thread_id;
    return FreezeStatus::signal_not_delivered;
}

FreezeStatus signal_unknown_threads(const ListingContext& listing) noexcept {
    const int descriptor = ::open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (descriptor < 0) return FreezeStatus::thread_list_unreadable;
    alignas(alignof(struct dirent64)) char entries[8192];
    FreezeStatus status = FreezeStatus::frozen;
    while (status == FreezeStatus::frozen) {
        const long got = ::syscall(SYS_getdents64, descriptor, entries, sizeof entries);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) status = FreezeStatus::thread_list_unreadable;
        if (got <= 0) break;
        for (long offset = 0; offset < got && status == FreezeStatus::frozen;) {
            const auto* entry = reinterpret_cast<const struct dirent64*>(entries + offset);
            offset += entry->d_reclen;
            pid_t thread_id = 0;
            if (parse_thread_id(entry->d_name, thread_id)) status = signal_thread(listing, thread_id);
        }
    }
    ::close(descriptor);
    return status;
}

bool slot_pending(std::uint32_t state) noexcept { return state == slot_signalled || state == slot_claimed; }

bool slot_holding_thread(std::uint32_t state) noexcept { return state == slot_claimed || state == slot_parked; }

bool blocked_past_grace(const ListingContext& listing, std::size_t index, std::int64_t now) noexcept {
    const std::int64_t grace = static_cast<std::int64_t>(listing.options->blocked_signal_grace_ms) * nanoseconds_per_millisecond;
    return listing.options->skip_threads_blocking_signal && now - signalled_at_ns[index] >= grace &&
           thread_blocks_signal(slots[index].thread_id.load(std::memory_order_relaxed), listing.signal_number);
}

void retire_threads_that_cannot_stop(const ListingContext& listing, std::int64_t now) noexcept {
    const std::size_t count = slot_count.load(std::memory_order_relaxed);
    for (std::size_t index = 0; index < count; ++index) {
        ThreadSlot& slot = slots[index];
        if (slot.state.load(std::memory_order_acquire) != slot_signalled) continue;
        const pid_t thread_id = slot.thread_id.load(std::memory_order_relaxed);
        std::uint32_t expected = slot_signalled;
        if (thread_has_exited(listing.process, thread_id)) {
            slot.state.compare_exchange_strong(expected, slot_gone, std::memory_order_acq_rel);
        } else if (blocked_past_grace(listing, index, now) &&
                   slot.state.compare_exchange_strong(expected, slot_skipped, std::memory_order_acq_rel)) {
            skipped_ids[skipped_count++] = thread_id;
        }
    }
}

pid_t first_pending_thread() noexcept {
    const std::size_t count = slot_count.load(std::memory_order_relaxed);
    for (std::size_t index = 0; index < count; ++index)
        if (slot_pending(slots[index].state.load(std::memory_order_acquire)))
            return slots[index].thread_id.load(std::memory_order_relaxed);
    return 0;
}

FreezeStatus wait_until_parked(const ListingContext& listing, std::int64_t deadline) noexcept {
    std::int64_t next_liveness_check = monotonic_ns() + liveness_check_interval_ns;
    for (;;) {
        const std::uint32_t seen = progress_word.load(std::memory_order_acquire);
        const pid_t pending = first_pending_thread();
        if (pending == 0) return FreezeStatus::frozen;
        const std::int64_t now = monotonic_ns();
        if (now >= next_liveness_check) {
            retire_threads_that_cannot_stop(listing, now);
            next_liveness_check = now + liveness_check_interval_ns;
            continue;
        }
        if (now >= deadline) {
            retire_threads_that_cannot_stop(listing, now);
            const pid_t stuck = first_pending_thread();
            if (stuck == 0) return FreezeStatus::frozen;
            failed_thread = stuck;
            return thread_blocks_signal(stuck, listing.signal_number) ? FreezeStatus::thread_blocks_signal
                                                                      : FreezeStatus::thread_did_not_stop;
        }
        futex_wait(progress_word, seen, stopper_poll_ns);
    }
}

FreezeStatus stop_every_thread(const FreezeOptions& options, int signal_number) noexcept {
    ListingContext listing;
    listing.self = current_thread_id();
    listing.process = ::getpid();
    listing.signal_number = signal_number;
    listing.options = &options;
    const std::int64_t deadline = monotonic_ns() + static_cast<std::int64_t>(options.stop_timeout_ms) * nanoseconds_per_millisecond;
    for (int pass = 0; pass < most_listing_passes; ++pass) {
        const std::size_t known_before = slot_count.load(std::memory_order_relaxed);
        const FreezeStatus listed = signal_unknown_threads(listing);
        if (listed != FreezeStatus::frozen) return listed;
        if (slot_count.load(std::memory_order_relaxed) == known_before) return FreezeStatus::frozen;
        const FreezeStatus waited = wait_until_parked(listing, deadline);
        if (waited != FreezeStatus::frozen) return waited;
    }
    return FreezeStatus::threads_kept_appearing;
}

void release_current_session() noexcept {
    const std::size_t count = slot_count.load(std::memory_order_relaxed);
    for (std::size_t index = 0; index < count; ++index) {
        std::uint32_t expected = slot_signalled;
        slots[index].state.compare_exchange_strong(expected, slot_abandoned, std::memory_order_acq_rel);
    }
    released_session.store(current_session, std::memory_order_release);
    release_word.fetch_add(1, std::memory_order_release);
    futex_wake_all(release_word);
}

bool wait_until_no_thread_held(std::uint32_t timeout_ms) noexcept {
    const std::int64_t deadline = monotonic_ns() + static_cast<std::int64_t>(timeout_ms) * nanoseconds_per_millisecond;
    for (;;) {
        const std::uint32_t seen = progress_word.load(std::memory_order_acquire);
        bool holding = false;
        const std::size_t count = slot_count.load(std::memory_order_relaxed);
        for (std::size_t index = 0; index < count && !holding; ++index)
            holding = slot_holding_thread(slots[index].state.load(std::memory_order_acquire));
        if (!holding) return true;
        if (monotonic_ns() >= deadline) return false;
        futex_wait(progress_word, seen, stopper_poll_ns);
    }
}

void collect_parked_slots() noexcept {
    parked_count = 0;
    const std::size_t count = slot_count.load(std::memory_order_relaxed);
    for (std::size_t index = 0; index < count; ++index)
        if (slots[index].state.load(std::memory_order_acquire) == slot_parked) parked_slots[parked_count++] = index;
}

FreezeStatus give_up(FreezeStatus status) noexcept {
    freeze_busy.store(false, std::memory_order_release);
    return status;
}
}

FreezeStatus freeze_other_threads(const FreezeOptions& options) noexcept {
    bool expected = false;
    if (!freeze_busy.compare_exchange_strong(expected, true, std::memory_order_acquire))
        return FreezeStatus::already_frozen;
    failed_thread = 0;
    parked_count = 0;
    skipped_count = 0;
    const FreezeStatus installed = ensure_handler_installed();
    if (installed != FreezeStatus::frozen) return give_up(installed);
    if (!wait_until_no_thread_held(options.stop_timeout_ms)) return give_up(FreezeStatus::previous_threads_still_parked);
    active_options = options;
    slot_count.store(0, std::memory_order_release);
    ++current_session;
    const FreezeStatus stopped = stop_every_thread(options, installed_signal.load(std::memory_order_relaxed));
    if (stopped != FreezeStatus::frozen) {
        release_current_session();
        wait_until_no_thread_held(options.resume_timeout_ms);
        return give_up(stopped);
    }
    collect_parked_slots();
    frozen_now = true;
    return FreezeStatus::frozen;
}

bool thaw_threads() noexcept {
    if (!frozen_now) return false;
    frozen_now = false;
    release_current_session();
    const bool all_resumed = wait_until_no_thread_held(active_options.resume_timeout_ms);
    freeze_busy.store(false, std::memory_order_release);
    return all_resumed;
}

bool threads_frozen() noexcept { return frozen_now; }

std::size_t frozen_thread_count() noexcept { return frozen_now ? parked_count : 0; }

FrozenThread frozen_thread(std::size_t index) noexcept {
    if (!frozen_now || index >= parked_count) return {};
    const ThreadSlot& slot = slots[parked_slots[index]];
    return {slot.thread_id.load(std::memory_order_relaxed), slot.wanted_ip.load(std::memory_order_relaxed)};
}

void redirect_frozen_thread(std::size_t index, std::uintptr_t instruction_pointer) noexcept {
    if (!frozen_now || index >= parked_count) return;
    slots[parked_slots[index]].wanted_ip.store(instruction_pointer, std::memory_order_release);
}

std::size_t skipped_thread_count() noexcept { return skipped_count; }

pid_t skipped_thread(std::size_t index) noexcept { return index < skipped_count ? skipped_ids[index] : 0; }

pid_t thread_that_failed_freeze() noexcept { return failed_thread; }

bool choose_freeze_signal(int signal_number) noexcept {
    if (installed_signal.load(std::memory_order_acquire) != 0 || !realtime_signal(signal_number)) return false;
    requested_signal = signal_number;
    return true;
}

int freeze_signal() noexcept { return installed_signal.load(std::memory_order_acquire); }

const char* freeze_status_name(FreezeStatus status) noexcept {
    switch (status) {
    case FreezeStatus::frozen: return "frozen";
    case FreezeStatus::already_frozen: return "already_frozen";
    case FreezeStatus::signal_unavailable: return "signal_unavailable";
    case FreezeStatus::signal_handler_replaced: return "signal_handler_replaced";
    case FreezeStatus::thread_list_unreadable: return "thread_list_unreadable";
    case FreezeStatus::too_many_threads: return "too_many_threads";
    case FreezeStatus::threads_kept_appearing: return "threads_kept_appearing";
    case FreezeStatus::thread_blocks_signal: return "thread_blocks_signal";
    case FreezeStatus::thread_did_not_stop: return "thread_did_not_stop";
    case FreezeStatus::signal_not_delivered: return "signal_not_delivered";
    case FreezeStatus::previous_threads_still_parked: return "previous_threads_still_parked";
    }
    return "unknown";
}
}
