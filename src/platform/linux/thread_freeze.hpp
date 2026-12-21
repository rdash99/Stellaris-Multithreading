#pragma once
#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace smt::platform {
enum class FreezeStatus : std::uint8_t {
    frozen,
    already_frozen,
    signal_unavailable,
    signal_handler_replaced,
    thread_list_unreadable,
    too_many_threads,
    threads_kept_appearing,
    thread_blocks_signal,
    thread_did_not_stop,
    signal_not_delivered,
    previous_threads_still_parked,
};

struct FreezeOptions {
    std::uint32_t stop_timeout_ms = 1000;
    std::uint32_t resume_timeout_ms = 1000;
    bool skip_threads_blocking_signal = false;
    std::uint32_t blocked_signal_grace_ms = 50;
};

struct FrozenThread {
    pid_t thread_id = 0;
    std::uintptr_t instruction_pointer = 0;
};

inline constexpr std::size_t freeze_thread_capacity = 4096;

FreezeStatus freeze_other_threads(const FreezeOptions& options = {}) noexcept;
bool thaw_threads() noexcept;
bool threads_frozen() noexcept;

std::size_t frozen_thread_count() noexcept;
FrozenThread frozen_thread(std::size_t index) noexcept;
void redirect_frozen_thread(std::size_t index, std::uintptr_t instruction_pointer) noexcept;

std::size_t skipped_thread_count() noexcept;
pid_t skipped_thread(std::size_t index) noexcept;
pid_t thread_that_failed_freeze() noexcept;

bool choose_freeze_signal(int signal_number) noexcept;
int freeze_signal() noexcept;
const char* freeze_status_name(FreezeStatus status) noexcept;

class ThreadFreeze {
public:
    explicit ThreadFreeze(const FreezeOptions& options = {}) noexcept : status_(freeze_other_threads(options)) {}
    ~ThreadFreeze() {
        if (frozen()) thaw_threads();
    }
    ThreadFreeze(const ThreadFreeze&) = delete;
    ThreadFreeze& operator=(const ThreadFreeze&) = delete;

    FreezeStatus status() const noexcept { return status_; }
    bool frozen() const noexcept { return status_ == FreezeStatus::frozen; }

private:
    FreezeStatus status_;
};
}
