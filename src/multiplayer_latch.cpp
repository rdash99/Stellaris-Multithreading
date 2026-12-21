#include "multiplayer_latch.hpp"
#if defined(_WIN32)
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <ctime>
#include <initializer_list>
#include <pthread.h>
#endif
#include <atomic>

namespace smt {
namespace {
LatchActions latch_actions{};
std::atomic<std::uint32_t> shutdowns{0};

#if defined(_WIN32)
DWORD WINAPI watch(void*) {
    bool tripped=false;
    while(!latch_poll(latch_actions,tripped)) Sleep(latch_poll_milliseconds);
    return 0;
}
#else
void pause_between_polls() noexcept {
    timespec remaining{0, latch_poll_milliseconds * 1000000L};
    while (::nanosleep(&remaining, &remaining) != 0 && errno == EINTR) {}
}

void* watch(void*) {
    bool tripped = false;
    while (!latch_poll(latch_actions, tripped)) pause_between_polls();
    return nullptr;
}

sigset_t signals_left_to_the_game() noexcept {
    sigset_t signals;
    sigfillset(&signals);
    for (const int fault : {SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP, SIGABRT}) sigdelset(&signals, fault);
    for (int realtime = SIGRTMIN; realtime <= SIGRTMAX; ++realtime) sigdelset(&signals, realtime);
    return signals;
}
#endif
}

bool latch_poll(const LatchActions& actions, bool& tripped) noexcept {
    // Unknown counts as multiplayer: a flag that cannot be read must not leave the features on.
    if(!tripped && actions.read(actions.context)==MultiplayerState::single_player) return false;
    tripped=true;
    if(!actions.shut_down(actions.context)) return false;
    shutdowns.fetch_add(1,std::memory_order_relaxed);
    return true;
}

bool start_multiplayer_latch(const LatchActions& actions) noexcept {
    latch_actions=actions;
#if defined(_WIN32)
    HANDLE thread=CreateThread(nullptr,0,&watch,nullptr,0,nullptr);
    if(!thread) return false;
    CloseHandle(thread);
    return true;
#else
    const sigset_t blocked = signals_left_to_the_game();
    sigset_t callers;
    if (pthread_sigmask(SIG_BLOCK, &blocked, &callers) != 0) return false;
    pthread_t thread;
    const bool started = pthread_create(&thread, nullptr, &watch, nullptr) == 0;
    pthread_sigmask(SIG_SETMASK, &callers, nullptr);
    if (started) pthread_detach(thread);
    return started;
#endif
}

std::uint32_t multiplayer_latch_shutdowns() noexcept { return shutdowns.load(std::memory_order_relaxed); }
}
