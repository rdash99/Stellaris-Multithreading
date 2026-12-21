#include "render_cap.hpp"
#include "feature_activity.hpp"
#include "build_guard.hpp"
#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif
#include <atomic>

namespace smt {
RenderFrame original_render_frame = nullptr;
MicroUpdate original_micro_update = nullptr;

namespace {
#if defined(_WIN32)
std::uint64_t qpc() {
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return static_cast<std::uint64_t>(now.QuadPart);
}
#else
constexpr std::uint64_t nanoseconds_per_second = 1000000000;
std::uint64_t monotonic_nanoseconds() {
    timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<std::uint64_t>(now.tv_sec) * nanoseconds_per_second + static_cast<std::uint64_t>(now.tv_nsec);
}
#endif
// Written by configure_render_cap before any hook is enabled; read-only afterwards.
#if defined(_WIN32)
RenderClock clock_now = &qpc;
#else
RenderClock clock_now = &monotonic_nanoseconds;
#endif
std::uint64_t frequency = 0;
std::uint32_t max_fps = 0, running_window_ms = 0;
// The engine calls both hooked functions from its main thread; atomics keep a stray caller harmless.
std::atomic<std::uint64_t> last_tick{0}, last_frame{0}, drawn{0}, dropped{0};
}

bool render_cap_routines_match(const unsigned char* base, const BuildAdapter& build) noexcept {
    const auto& cap = build.render_cap;
    return cap.render_frame.size && cap.micro_update.size && cap.max_fps &&
           expected_code(base + cap.render_frame.rva, cap.render_frame.size, cap.render_frame.sha256) &&
           expected_code(base + cap.micro_update.rva, cap.micro_update.size, cap.micro_update.sha256);
}

void configure_render_cap(const RenderCapLayout& layout, RenderClock clock, std::uint64_t clock_frequency) noexcept {
#if defined(_WIN32)
    clock_now = clock ? clock : &qpc;
    if (clock_frequency) {
        frequency = clock_frequency;
    } else {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        frequency = static_cast<std::uint64_t>(f.QuadPart);
    }
#else
    clock_now = clock ? clock : &monotonic_nanoseconds;
    frequency = clock_frequency ? clock_frequency : nanoseconds_per_second;
#endif
    max_fps = layout.max_fps;
    running_window_ms = layout.running_window_ms;
    last_tick = 0; last_frame = 0; drawn = 0; dropped = 0;
}

bool render_cap_allows(std::uint64_t now, std::uint64_t tick, std::uint64_t frame, std::uint64_t hz, std::uint32_t fps,
                       std::uint32_t window_ms) noexcept {
    if (!fps || !hz) return true;                                        // no cap configured
    const bool running = tick != 0 && now >= tick && (now - tick) * 1000 <= static_cast<std::uint64_t>(window_ms) * hz;
    if (!running) return true;                                           // paused, menus, loading: every frame
    return frame == 0 || now < frame || (now - frame) * fps >= hz;       // at most `fps` frames a second
}

void render_frame_entry(void* a, void* b, void* c, void* d) {
    const std::uint64_t now = clock_now();
    if (!render_cap_allows(now, last_tick.load(std::memory_order_relaxed), last_frame.load(std::memory_order_relaxed),
                           frequency, max_fps, running_window_ms)) {
        dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    last_frame.store(now, std::memory_order_relaxed);
    drawn.fetch_add(1, std::memory_order_relaxed);
    original_render_frame(a, b, c, d);
}

void micro_update_entry(void* a, void* b, void* c, void* d) {
    last_tick.store(clock_now(), std::memory_order_relaxed);
    original_micro_update(a, b, c, d);
}

std::uint64_t render_cap_drawn() noexcept { return drawn.load(std::memory_order_relaxed); }
std::uint64_t render_cap_dropped() noexcept { return dropped.load(std::memory_order_relaxed); }
}

// The activity summary's view of the counts above (feature_activity.hpp).
namespace {
void read_render_activity(std::uint64_t (&t)[smt::activity_slots]) noexcept {
    t[0] = smt::render_cap_dropped();
    t[1] = smt::render_cap_drawn();
}
smt::ActivityCounter render_activity{"render_cap", smt::render_cap,
                                     {{smt::activity_work, "frames not drawn while the game ran"},
                                      {smt::activity_other, "frames drawn"}},
                                     &read_render_activity};
}
