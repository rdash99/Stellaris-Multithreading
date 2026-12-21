#include "multiplayer_latch.hpp"
#include <atomic>
#include <csignal>
#include <cstdio>
#include <pthread.h>
#include <time.h>

namespace {
int failures = 0;

void expect(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

struct FakeSession {
    std::atomic<smt::MultiplayerState> state{smt::MultiplayerState::single_player};
    std::atomic<int> refusals_left{0};
    std::atomic<int> attempts{0};
    std::atomic<int> completed{0};
    std::atomic<bool> blocks_termination{false};
    std::atomic<bool> accepts_realtime{false};
};

smt::MultiplayerState read_session(void* context) { return static_cast<FakeSession*>(context)->state.load(); }

bool shut_down(void* context) {
    FakeSession& session = *static_cast<FakeSession*>(context);
    sigset_t blocked;
    pthread_sigmask(SIG_BLOCK, nullptr, &blocked);
    session.blocks_termination = sigismember(&blocked, SIGTERM) == 1 && sigismember(&blocked, SIGCHLD) == 1;
    session.accepts_realtime = sigismember(&blocked, SIGRTMAX - 2) == 0;
    ++session.attempts;
    if (session.refusals_left > 0) {
        --session.refusals_left;
        return false;
    }
    ++session.completed;
    return true;
}

void sleep_milliseconds(long milliseconds) {
    timespec remaining{milliseconds / 1000, milliseconds % 1000 * 1000000L};
    while (::nanosleep(&remaining, &remaining) != 0) {}
}
}

int main() {
    {
        FakeSession session;
        session.state = smt::MultiplayerState::multiplayer;
        session.refusals_left = 3;
        bool tripped = false;
        int polls = 0;
        while (!smt::latch_poll({&read_session, &shut_down, &session}, tripped)) {
            ++polls;
            session.state = smt::MultiplayerState::single_player;
        }
        expect(polls == 3 && session.attempts == 4 && session.completed == 1,
               "a refused shutdown is retried until it completes, even after the flag drops");
    }
    {
        FakeSession session;
        session.state = smt::MultiplayerState::unknown;
        bool tripped = false;
        expect(smt::latch_poll({&read_session, &shut_down, &session}, tripped), "an unreadable flag counts as multiplayer");
    }
    static FakeSession session;
    const std::uint32_t before = smt::multiplayer_latch_shutdowns();
    sigset_t mask_before, mask_after;
    pthread_sigmask(SIG_BLOCK, nullptr, &mask_before);
    expect(smt::start_multiplayer_latch({&read_session, &shut_down, &session}), "the watcher thread starts");
    pthread_sigmask(SIG_BLOCK, nullptr, &mask_after);
    expect(sigismember(&mask_before, SIGTERM) == sigismember(&mask_after, SIGTERM), "the caller's signal mask is put back");
    sleep_milliseconds(5 * smt::latch_poll_milliseconds);
    expect(session.attempts == 0, "the watcher leaves a single-player game alone");
    session.state = smt::MultiplayerState::multiplayer;
    int waited = 0;
    for (; waited < 5000 && smt::multiplayer_latch_shutdowns() == before; waited += 5) sleep_milliseconds(5);
    expect(session.completed == 1 && waited < 1000, "the watcher shuts down soon after multiplayer appears");
    expect(session.blocks_termination, "the watcher leaves the process's ordinary signals to the game");
    expect(session.accepts_realtime, "the watcher still accepts the signal that stops threads");
    session.state = smt::MultiplayerState::single_player;
    sleep_milliseconds(5 * smt::latch_poll_milliseconds);
    expect(session.attempts == 1 && smt::multiplayer_latch_shutdowns() == before + 1, "the latch never re-arms");
    std::printf("%s\n", failures ? "multiplayer_latch_test: FAILED" : "multiplayer_latch_test: all passed");
    return failures ? 1 : 0;
}
