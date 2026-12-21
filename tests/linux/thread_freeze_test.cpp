#include "hook_test_support.hpp"
#include "platform/linux/proc_maps.hpp"
#include "platform/linux/thread_freeze.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <mutex>
#include <pthread.h>
#include <thread>
#include <vector>

using smt::test::expect;
using namespace smt::platform;
using namespace std::chrono_literals;

namespace {
std::atomic<int> foreign_signals_seen{0};

void foreign_handler(int, siginfo_t* info, void*) {
    if (info && info->si_code == SI_QUEUE) foreign_signals_seen.fetch_add(1);
}

void chained_handler_receives_foreign_signals() {
    const int chosen = SIGRTMIN + 6;
    struct sigaction action {};
    action.sa_sigaction = foreign_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    sigaction(chosen, &action, nullptr);
    expect(choose_freeze_signal(chosen), "a chosen realtime signal is accepted before first use");
    expect(!choose_freeze_signal(SIGUSR1), "a non-realtime signal is refused");
    {
        ThreadFreeze freeze;
        expect(freeze.frozen(), "a freeze with no other thread succeeds");
        expect(frozen_thread_count() == 0, "a freeze with no other thread stops nothing");
    }
    expect(freeze_signal() == chosen, "the freeze uses the chosen signal");
    expect(!choose_freeze_signal(SIGRTMIN + 7), "the signal cannot change once installed");
    union sigval value {};
    sigqueue(getpid(), chosen, value);
    for (int wait = 0; wait < 100 && foreign_signals_seen.load() == 0; ++wait) std::this_thread::sleep_for(1ms);
    expect(foreign_signals_seen.load() == 1, "a signal from elsewhere reaches the previous handler");
}

struct Worker {
    std::thread thread;
    std::atomic<pid_t> thread_id{0};
    std::atomic<std::uint64_t> progress{0};
};

std::atomic<bool> stop_workers{false};

__attribute__((noinline)) void spin_counting(std::atomic<std::uint64_t>& progress) {
    while (!stop_workers.load(std::memory_order_relaxed)) progress.fetch_add(1, std::memory_order_relaxed);
}

void start_spinner(Worker& worker) {
    worker.thread = std::thread([&worker] {
        worker.thread_id = smt::test::current_thread_id();
        spin_counting(worker.progress);
    });
}

void start_sleeper(Worker& worker) {
    worker.thread = std::thread([&worker] {
        worker.thread_id = smt::test::current_thread_id();
        while (!stop_workers.load()) {
            timespec pause{0, 1000000};
            nanosleep(&pause, nullptr);
            worker.progress.fetch_add(1);
        }
    });
}

std::mutex waiter_lock;
std::condition_variable waiter_signal;

void start_waiter(Worker& worker) {
    worker.thread = std::thread([&worker] {
        worker.thread_id = smt::test::current_thread_id();
        std::unique_lock lock(waiter_lock);
        while (!stop_workers.load()) {
            waiter_signal.wait_for(lock, 5ms);
            worker.progress.fetch_add(1);
        }
    });
}

void wait_until_running(std::vector<Worker>& workers) {
    for (Worker& worker : workers)
        while (worker.thread_id.load() == 0 || worker.progress.load() == 0) std::this_thread::sleep_for(1ms);
}

std::vector<std::uint64_t> progress_of(const std::vector<Worker>& workers) {
    std::vector<std::uint64_t> values;
    for (const Worker& worker : workers) values.push_back(worker.progress.load());
    return values;
}

bool every_worker_advanced(const std::vector<Worker>& workers, const std::vector<std::uint64_t>& before) {
    const auto give_up = std::chrono::steady_clock::now() + 2s;
    for (std::size_t index = 0; index < workers.size(); ++index)
        while (workers[index].progress.load() <= before[index]) {
            if (std::chrono::steady_clock::now() > give_up) return false;
            std::this_thread::sleep_for(1ms);
        }
    return true;
}

bool frozen_threads_match(const std::vector<Worker>& workers) {
    if (frozen_thread_count() != workers.size()) return false;
    for (std::size_t index = 0; index < frozen_thread_count(); ++index) {
        const FrozenThread thread = frozen_thread(index);
        const bool known = std::any_of(workers.begin(), workers.end(),
                                       [&](const Worker& worker) { return worker.thread_id.load() == thread.thread_id; });
        if (!known || !address_is_executable(thread.instruction_pointer)) return false;
    }
    return true;
}

void stops_and_resumes_workers(std::vector<Worker>& workers) {
    ThreadFreeze freeze;
    expect(freeze.frozen(), "every worker stops");
    expect(threads_frozen(), "the freeze reports itself in place");
    expect(frozen_threads_match(workers), "each stopped worker is reported once with an executable instruction pointer");
    const auto before = progress_of(workers);
    std::this_thread::sleep_for(30ms);
    expect(progress_of(workers) == before, "no worker makes progress while frozen");
    expect(freeze_other_threads() == FreezeStatus::already_frozen, "a second freeze while frozen is refused");
    expect(thaw_threads(), "every worker resumes");
    expect(!thaw_threads(), "a second thaw does nothing");
    std::this_thread::sleep_for(30ms);
    expect(every_worker_advanced(workers, before), "every worker runs again after the thaw");
}

void repeated_freezes(std::vector<Worker>& workers) {
    int frozen = 0;
    int thawed = 0;
    for (int round = 0; round < 300; ++round) {
        if (freeze_other_threads() != FreezeStatus::frozen) continue;
        ++frozen;
        if (frozen_threads_match(workers) && thaw_threads()) ++thawed;
    }
    expect(frozen == 300 && thawed == 300, "300 freeze and thaw rounds in a row all succeed");
    const auto before = progress_of(workers);
    std::this_thread::sleep_for(30ms);
    expect(every_worker_advanced(workers, before), "the workers still run after many rounds");
}

void redirects_a_frozen_thread() {
    unsigned char* code = static_cast<unsigned char*>(
        mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    const unsigned char loops[] = {0xF0, 0x48, 0xFF, 0x07, 0x80, 0x3A, 0x00, 0x74, 0xF7, 0xC3};
    std::memset(code, 0xCC, 4096);
    std::memcpy(code, loops, sizeof loops);
    std::memcpy(code + 0x20, loops, sizeof loops);
    code[0x23] = 0x06;
    mprotect(code, 4096, PROT_READ | PROT_EXEC);
    using RunLoops = void (*)(std::uint64_t*, std::uint64_t*, volatile char*);
    const auto run_loops = reinterpret_cast<RunLoops>(code);
    alignas(8) static std::uint64_t first_loop_count = 0;
    alignas(8) static std::uint64_t second_loop_count = 0;
    static volatile char stop_loops = 0;
    std::atomic<pid_t> looper_id{0};
    std::thread looper([&] {
        looper_id = smt::test::current_thread_id();
        run_loops(&first_loop_count, &second_loop_count, &stop_loops);
    });
    while (__atomic_load_n(&first_loop_count, __ATOMIC_RELAXED) == 0) std::this_thread::sleep_for(1ms);
    bool redirected = false;
    {
        ThreadFreeze freeze;
        for (std::size_t index = 0; index < frozen_thread_count(); ++index) {
            const FrozenThread thread = frozen_thread(index);
            const auto start = reinterpret_cast<std::uintptr_t>(code);
            if (thread.thread_id != looper_id.load()) continue;
            if (thread.instruction_pointer < start || thread.instruction_pointer >= start + 9) continue;
            redirect_frozen_thread(index, thread.instruction_pointer + 0x20);
            redirected = frozen_thread(index).instruction_pointer == thread.instruction_pointer + 0x20;
        }
    }
    expect(redirected, "the looping thread is found inside the first loop and redirected");
    const auto give_up = std::chrono::steady_clock::now() + 2s;
    while (__atomic_load_n(&second_loop_count, __ATOMIC_RELAXED) < 1000 && std::chrono::steady_clock::now() < give_up)
        std::this_thread::sleep_for(1ms);
    const std::uint64_t first_after = __atomic_load_n(&first_loop_count, __ATOMIC_RELAXED);
    const std::uint64_t second_after = __atomic_load_n(&second_loop_count, __ATOMIC_RELAXED);
    std::this_thread::sleep_for(20ms);
    expect(__atomic_load_n(&first_loop_count, __ATOMIC_RELAXED) == first_after,
           "after the thaw the redirected thread no longer runs the first loop");
    expect(second_after >= 1000, "after the thaw the redirected thread runs the second loop");
    stop_loops = 1;
    looper.join();
    expect(true, "the redirected thread returns normally");
    munmap(code, 4096);
}

bool clear_churn_failure(FreezeStatus status) {
    return status == FreezeStatus::threads_kept_appearing || status == FreezeStatus::thread_did_not_stop ||
           status == FreezeStatus::thread_blocks_signal;
}

void threads_appearing_and_exiting(std::vector<Worker>& workers, bool skip_blocking) {
    FreezeOptions options;
    options.skip_threads_blocking_signal = skip_blocking;
    std::atomic<bool> stop_spawning{false};
    std::atomic<std::uint64_t> spawned{0};
    std::atomic<int> alive{0};
    std::thread spawner([&] {
        while (!stop_spawning.load()) {
            alive.fetch_add(1);
            std::thread([&] {
                spawned.fetch_add(1);
                volatile int work = 0;
                for (int step = 0; step < 1000; ++step) work = work + step;
                alive.fetch_sub(1);
            }).detach();
        }
    });
    while (spawned.load() < 100) std::this_thread::sleep_for(1ms);
    int frozen = 0;
    int clear_failures = 0;
    int unexpected = 0;
    bool spawning_stood_still = true;
    const auto began = std::chrono::steady_clock::now();
    for (int round = 0; round < 50; ++round) {
        const FreezeStatus status = freeze_other_threads(options);
        if (status == FreezeStatus::frozen) {
            ++frozen;
            const std::uint64_t before = spawned.load();
            std::this_thread::sleep_for(5ms);
            if (spawned.load() != before) spawning_stood_still = false;
            thaw_threads();
        } else if (clear_churn_failure(status)) {
            ++clear_failures;
            std::printf("INFO: churn freeze refused clearly: %s at thread %d\n", freeze_status_name(status),
                        static_cast<int>(thread_that_failed_freeze()));
        } else {
            ++unexpected;
            std::printf("INFO: churn freeze ended %s at thread %d\n", freeze_status_name(status),
                        static_cast<int>(thread_that_failed_freeze()));
        }
    }
    const auto took = std::chrono::steady_clock::now() - began;
    stop_spawning = true;
    spawner.join();
    while (alive.load() > 0) std::this_thread::sleep_for(1ms);
    std::printf("INFO: churn rounds%s frozen %d, refused %d, other %d, %lld ms\n",
                skip_blocking ? " skipping threads that block the signal," : "", frozen, clear_failures, unexpected,
                static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(took).count()));
    expect(unexpected == 0, "with threads starting and exiting, each freeze either succeeds or fails clearly");
    expect(frozen > 0, "with threads starting and exiting, freezes still succeed");
    expect(spawning_stood_still, "no thread starts while the world is frozen");
    expect(took < 60s, "the churn rounds end in bounded time");
    const auto before = progress_of(workers);
    std::this_thread::sleep_for(20ms);
    expect(every_worker_advanced(workers, before), "the workers still run after the churn");
}

void thread_blocking_the_signal(std::vector<Worker>& workers) {
    std::atomic<pid_t> blocker_id{0};
    std::atomic<std::uint64_t> blocker_progress{0};
    std::atomic<bool> unblock{false};
    std::atomic<bool> stop_blocker{false};
    std::thread blocker([&] {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_BLOCK, &all, nullptr);
        blocker_id = smt::test::current_thread_id();
        while (!unblock.load()) blocker_progress.fetch_add(1);
        pthread_sigmask(SIG_UNBLOCK, &all, nullptr);
        while (!stop_blocker.load()) blocker_progress.fetch_add(1);
    });
    while (blocker_progress.load() == 0) std::this_thread::sleep_for(1ms);

    FreezeOptions strict;
    strict.stop_timeout_ms = 200;
    const auto began = std::chrono::steady_clock::now();
    const FreezeStatus refused = freeze_other_threads(strict);
    const auto took = std::chrono::steady_clock::now() - began;
    expect(refused == FreezeStatus::thread_blocks_signal, "a thread blocking the signal makes the freeze fail clearly");
    expect(thread_that_failed_freeze() == blocker_id.load(), "the failure names the blocking thread");
    expect(took < 2s, "the refusal comes after the bounded wait");
    expect(!threads_frozen(), "nothing stays frozen after a refusal");
    auto before = progress_of(workers);
    std::this_thread::sleep_for(20ms);
    expect(every_worker_advanced(workers, before), "workers stopped before the refusal run again");

    FreezeOptions tolerant;
    tolerant.skip_threads_blocking_signal = true;
    {
        ThreadFreeze freeze(tolerant);
        expect(freeze.frozen(), "skipping threads that block the signal lets the freeze succeed");
        expect(skipped_thread_count() == 1 && skipped_thread(0) == blocker_id.load(), "the skipped thread is reported");
        const std::uint64_t blocker_before = blocker_progress.load();
        std::this_thread::sleep_for(10ms);
        expect(blocker_progress.load() > blocker_before, "the skipped thread keeps running");
    }

    unblock = true;
    std::this_thread::sleep_for(20ms);
    const std::uint64_t after_unblock = blocker_progress.load();
    const auto give_up = std::chrono::steady_clock::now() + 2s;
    while (blocker_progress.load() <= after_unblock && std::chrono::steady_clock::now() < give_up)
        std::this_thread::sleep_for(1ms);
    expect(blocker_progress.load() > after_unblock, "a late signal from the refused freeze is dropped harmlessly");
    {
        ThreadFreeze freeze;
        expect(freeze.frozen() && frozen_thread_count() == workers.size() + 1,
               "once it unblocks the signal the thread is frozen too");
    }
    stop_blocker = true;
    blocker.join();
}
}

int main() {
    chained_handler_receives_foreign_signals();
    std::vector<Worker> workers(10);
    for (std::size_t index = 0; index < 6; ++index) start_spinner(workers[index]);
    for (std::size_t index = 6; index < 8; ++index) start_sleeper(workers[index]);
    for (std::size_t index = 8; index < 10; ++index) start_waiter(workers[index]);
    wait_until_running(workers);
    stops_and_resumes_workers(workers);
    repeated_freezes(workers);
    redirects_a_frozen_thread();
    threads_appearing_and_exiting(workers, false);
    threads_appearing_and_exiting(workers, true);
    thread_blocking_the_signal(workers);
    stop_workers = true;
    waiter_signal.notify_all();
    for (Worker& worker : workers) worker.thread.join();
    expect(true, "every worker joins");
    return smt::test::finish("thread_freeze_test");
}
