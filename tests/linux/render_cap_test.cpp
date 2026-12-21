#include "build_adapter.hpp"
#include "dll_files.hpp"
#include "render_cap.hpp"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <sys/mman.h>
#include <vector>

namespace smt {
std::vector<std::string> captured_log;
__attribute__((weak)) void append_dll_log(const char* line) noexcept { captured_log.emplace_back(line); }
}

namespace {
void check(bool ok, const char* message) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

enum ExternalKind : std::uint32_t { external_call, external_jump, external_rip, external_fs };

struct External { std::uint32_t kind, offset, displacement; std::uint64_t target; };

struct FixtureRoutine {
    std::uint64_t rva = 0;
    std::vector<unsigned char> code;
    char sha256[65] = {};
    std::vector<External> externals;
};

struct Constant { std::uint64_t rva; std::vector<unsigned char> bytes; };

struct Fixture {
    std::uint32_t call_sites = 0, max_fps = 0, running_window_ms = 0;
    FixtureRoutine render_frame, micro_update;
    std::vector<Constant> constants;
};

template <typename T> T read_value(FILE* input, const char* what) {
    T value{};
    check(std::fread(&value, sizeof value, 1, input) == 1, what);
    return value;
}

FixtureRoutine read_routine(FILE* input) {
    FixtureRoutine routine;
    routine.rva = read_value<std::uint64_t>(input, "routine rva");
    const auto size = read_value<std::uint32_t>(input, "routine size");
    check(size > 0 && size < 0x10000, "routine size is plausible");
    check(std::fread(routine.sha256, 1, 64, input) == 64, "routine digest");
    const auto count = read_value<std::uint32_t>(input, "external count");
    routine.code.resize(size);
    check(std::fread(routine.code.data(), 1, size, input) == size, "routine bytes");
    for (std::uint32_t i = 0; i < count; ++i) {
        External e{};
        e.kind = read_value<std::uint32_t>(input, "external kind");
        e.offset = read_value<std::uint32_t>(input, "external offset");
        e.displacement = read_value<std::uint32_t>(input, "external displacement");
        e.target = read_value<std::uint64_t>(input, "external target");
        check(e.kind <= external_fs && e.displacement + 4 <= size, "external record");
        routine.externals.push_back(e);
    }
    return routine;
}

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private render cap fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTRNL01", 8), "fixture header");
    Fixture fixture;
    fixture.call_sites = read_value<std::uint32_t>(input, "call sites");
    fixture.max_fps = read_value<std::uint32_t>(input, "max fps");
    fixture.running_window_ms = read_value<std::uint32_t>(input, "running window");
    fixture.render_frame = read_routine(input);
    fixture.micro_update = read_routine(input);
    const auto constants = read_value<std::uint32_t>(input, "constant count");
    for (std::uint32_t i = 0; i < constants; ++i) {
        Constant constant;
        constant.rva = read_value<std::uint64_t>(input, "constant rva");
        constant.bytes.resize(read_value<std::uint32_t>(input, "constant size"));
        check(std::fread(constant.bytes.data(), 1, constant.bytes.size(), input) == constant.bytes.size(), "constant");
        fixture.constants.push_back(constant);
    }
    check(std::fgetc(input) == EOF, "no trailing fixture data");
    std::fclose(input);
    return fixture;
}

constexpr std::uint64_t text_begin = 0x800000, text_end = 0x3829661, image_span = 0x5610000;
constexpr std::uint64_t rva_app = 0x4acef10, rva_timer_now = 0x34aa530, rva_elapsed = 0x34aa570,
                        rva_draw = 0x2eb6090, rva_flush = 0x2f090c0, rva_saved_flag = 0x47c7608,
                        rva_drawing_flag = 0x47c7601, rva_present_seconds = 0x4cc48d0, rva_frame_budget = 0x386a288,
                        rva_frame_slack = 0x4acf6b0;
constexpr std::size_t app_renderer = 0x140, app_gate = 0x5d0, renderer_view_slot = 15;
using SysvRenderFrame = void (*)();

class FakeImage {
public:
    FakeImage() {
        void* mapped = mmap(nullptr, image_span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        check(mapped != MAP_FAILED, "map the fake image");
        base_ = static_cast<unsigned char*>(mapped);
    }
    ~FakeImage() { munmap(base_, image_span); }
    FakeImage(const FakeImage&) = delete;
    FakeImage& operator=(const FakeImage&) = delete;

    unsigned char* at(std::uint64_t rva) const { return base_ + rva; }
    template <typename T> T& value(std::uint64_t rva) const { return *reinterpret_cast<T*>(base_ + rva); }

    void place(std::uint64_t rva, const void* bytes, std::size_t size) {
        check(rva + size <= image_span, "placement inside the image");
        for (const auto& [start, length] : placed_)
            check(rva + size <= start || start + length <= rva, "placements do not overlap");
        placed_.push_back({rva, size});
        std::memcpy(base_ + rva, bytes, size);
    }

    void stub(std::uint64_t rva, const void* function) {
        unsigned char code[12] = {0x48, 0xb8};
        std::memcpy(code + 2, &function, 8);
        code[10] = 0xff;
        code[11] = 0xe0;
        place(rva, code, sizeof code);
    }

    void trap(std::uint64_t rva, const void* handler) {
        unsigned char code[22] = {0x48, 0xbf};
        std::memcpy(code + 2, &rva, 8);
        code[10] = 0x48;
        code[11] = 0xb8;
        std::memcpy(code + 12, &handler, 8);
        code[20] = 0xff;
        code[21] = 0xe0;
        place(rva, code, sizeof code);
    }

    void text_protection(int protection) {
        check(mprotect(base_ + text_begin, text_end - text_begin, protection) == 0, "protect the fake text");
    }

private:
    unsigned char* base_ = nullptr;
    std::vector<std::pair<std::uint64_t, std::size_t>> placed_;
};

[[noreturn]] void unexpected_call(std::uint64_t rva) {
    std::fprintf(stderr, "FAIL: RenderFrame called an engine routine the test did not provide: %#llx\n",
                 static_cast<unsigned long long>(rva));
    std::exit(1);
}

FakeImage* image = nullptr;
unsigned char app[0x600];
void* renderer_vtable[32];
void* renderer[2] = {renderer_vtable, nullptr};
unsigned char frame_view[0x80];
int draws = 0, views = 0, flushes = 0, misplaced = 0, timer_reads = 0;
std::uint64_t timer_microseconds = 0;
constexpr double draw_seconds = 0.004, present_seconds = 0.002;

std::uint64_t stand_in_timer_now() {
    ++timer_reads;
    timer_microseconds += 4000;
    return timer_microseconds;
}

double stand_in_elapsed(std::uint64_t start, std::uint64_t end) {
    if (end - start != 4000) ++misplaced;
    return draw_seconds;
}

void stand_in_draw(void* drawn_renderer, int mode) {
    ++draws;
    if (drawn_renderer != renderer || mode != 0) ++misplaced;
    if (app[app_gate] != 1 || image->value<unsigned char>(rva_saved_flag) != 1 ||
        image->value<unsigned char>(rva_drawing_flag) != 1)
        ++misplaced;
}

void* stand_in_view(void* viewed_renderer) {
    ++views;
    if (viewed_renderer != renderer) ++misplaced;
    return frame_view;
}

void stand_in_flush(void* view) {
    ++flushes;
    if (view != frame_view) ++misplaced;
}

std::uint64_t now_ms = 0;
std::uint64_t fake_clock() { return now_ms; }
int ticks = 0, wrong_state = 0;
void* const game_state = reinterpret_cast<void*>(0x5eed5eed000);
__attribute__((noinline)) void fake_micro_update(void* state, void*, void*, void*) {
    ++ticks;
    if (state != game_state) ++wrong_state;
    asm volatile("");
}

void* const unread[3] = {reinterpret_cast<void*>(0x1111), reinterpret_cast<void*>(0x2222), reinterpret_cast<void*>(0x3333)};
void render() { smt::render_frame_entry(unread[0], unread[1], unread[2], nullptr); }
void tick() { smt::micro_update_entry(game_state, unread[0], unread[1], unread[2]); }

void sleep_ms(long milliseconds) {
    timespec pause{milliseconds / 1000, (milliseconds % 1000) * 1000000};
    while (nanosleep(&pause, &pause) != 0) {}
}

void set_routine(smt::Routine& target, const FixtureRoutine& routine) {
    target.rva = routine.rva;
    target.size = routine.code.size();
    target.sha256 = routine.sha256;
}

bool same_routine(const smt::Routine& adapter, const FixtureRoutine& routine) {
    return adapter.rva == routine.rva && adapter.size == routine.code.size() && adapter.sha256 &&
           !std::strcmp(adapter.sha256, routine.sha256);
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    smt::RenderCapLayout layout{};
    set_routine(layout.render_frame, fixture.render_frame);
    set_routine(layout.micro_update, fixture.micro_update);
    layout.call_sites = fixture.call_sites;
    layout.max_fps = fixture.max_fps;
    layout.running_window_ms = fixture.running_window_ms;
    check(layout.max_fps == 10 && layout.running_window_ms == 250 && layout.call_sites >= 5,
          "reviewed policy and call-site evidence");
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    const bool adapter_offers = build->features & smt::render_cap;
    if (adapter_offers)
        check(same_routine(build->render_cap.render_frame, fixture.render_frame) &&
              same_routine(build->render_cap.micro_update, fixture.micro_update) &&
              build->render_cap.call_sites == layout.call_sites && build->render_cap.max_fps == layout.max_fps &&
              build->render_cap.running_window_ms == layout.running_window_ms,
              "the build's adapter holds the fixture's layout");

    FakeImage fake;
    image = &fake;
    fake.place(fixture.render_frame.rva, fixture.render_frame.code.data(), fixture.render_frame.code.size());
    fake.place(fixture.micro_update.rva, fixture.micro_update.code.data(), fixture.micro_update.code.size());
    for (const Constant& constant : fixture.constants) {
        const bool inside_routine =
            (constant.rva >= fixture.render_frame.rva && constant.rva < fixture.render_frame.rva + fixture.render_frame.code.size()) ||
            (constant.rva >= fixture.micro_update.rva && constant.rva < fixture.micro_update.rva + fixture.micro_update.code.size());
        if (!inside_routine) std::memcpy(fake.at(constant.rva), constant.bytes.data(), constant.bytes.size());
    }
    const std::pair<std::uint64_t, const void*> stand_ins[] = {
        {rva_timer_now, reinterpret_cast<const void*>(&stand_in_timer_now)},
        {rva_elapsed, reinterpret_cast<const void*>(&stand_in_elapsed)},
        {rva_draw, reinterpret_cast<const void*>(&stand_in_draw)},
        {rva_flush, reinterpret_cast<const void*>(&stand_in_flush)}};
    int stubbed = 0, trapped = 0;
    std::vector<std::uint64_t> branch_targets;
    for (const External& e : fixture.render_frame.externals) {
        if (e.kind != external_call && e.kind != external_jump) continue;
        bool seen = false;
        for (std::uint64_t t : branch_targets) seen |= t == e.target;
        if (seen) continue;
        branch_targets.push_back(e.target);
        const void* stand_in = nullptr;
        for (const auto& [rva, function] : stand_ins)
            if (rva == e.target) stand_in = function;
        if (stand_in) {
            fake.stub(e.target, stand_in);
            ++stubbed;
        } else {
            fake.trap(e.target, reinterpret_cast<const void*>(&unexpected_call));
            ++trapped;
        }
    }
    check(stubbed == 4, "RenderFrame calls exactly the four engine routines the test stands in for");
    check(fixture.render_frame.externals.size() == 16 && trapped == 1,
          "RenderFrame's externals are the reviewed ones; only the unwinder's resume is left as a trap");
    for (const External& e : fixture.render_frame.externals)
        if (e.kind == external_fs) check(false, "RenderFrame reads no thread-local data");

    renderer_vtable[renderer_view_slot] = reinterpret_cast<void*>(&stand_in_view);
    void* renderer_pointer = renderer;
    std::memcpy(app + app_renderer, &renderer_pointer, 8);
    fake.value<void*>(rva_app) = app;
    fake.value<double>(rva_present_seconds) = present_seconds;
    const double frame_budget = fake.value<double>(rva_frame_budget);
    check(frame_budget > 0.03 && frame_budget < 0.04, "RenderFrame's frame budget constant is a thirtieth of a second");

    unsigned char* base = fake.at(0);
    smt::BuildAdapter local{};
    local.render_cap = layout;
    int mutations = 0;
    check(!smt::render_cap_routines_match(base, local), "data memory is refused");
    fake.text_protection(PROT_READ | PROT_EXEC);
    check(smt::render_cap_routines_match(base, local), "both routines match their reviewed bytes at their RVAs");
    for (std::uint64_t at : {fixture.render_frame.rva, fixture.render_frame.rva + fixture.render_frame.code.size() / 2,
                             fixture.micro_update.rva + fixture.micro_update.code.size() / 3}) {
        fake.text_protection(PROT_READ | PROT_WRITE);
        *fake.at(at) ^= 0x01;
        fake.text_protection(PROT_READ | PROT_EXEC);
        check(!smt::render_cap_routines_match(base, local), "a modified routine is refused");
        fake.text_protection(PROT_READ | PROT_WRITE);
        *fake.at(at) ^= 0x01;
        fake.text_protection(PROT_READ | PROT_EXEC);
        ++mutations;
    }
    check(smt::render_cap_routines_match(base, local), "restored routines match again");
    {
        smt::BuildAdapter off = local;
        off.render_cap.max_fps = 0;
        check(!smt::render_cap_routines_match(base, off), "a layout without a cap is refused");
        ++mutations;
    }

    const std::uint64_t hz = 1000;
    check(smt::render_cap_allows(500, 0, 450, hz, 10, 250), "no tick yet: every frame");
    check(!smt::render_cap_allows(500, 480, 450, hz, 10, 250), "running, 50 ms after a frame: dropped");
    check(smt::render_cap_allows(550, 480, 450, hz, 10, 250), "running, 100 ms after a frame: drawn");
    check(smt::render_cap_allows(800, 549, 790, hz, 10, 250), "251 ms after the last tick: not running, drawn");
    check(!smt::render_cap_allows(800, 550, 790, hz, 10, 250), "250 ms after the last tick: still running");
    check(smt::render_cap_allows(500, 480, 450, hz, 0, 250), "a zero cap never drops");
    const std::uint64_t ns = 1000000000, uptime = 40ull * 24 * 3600 * ns;
    check(!smt::render_cap_allows(uptime + 50 * ns / 1000, uptime, uptime, ns, 10, 250),
          "nanosecond clock after 40 days of uptime, 50 ms after a frame: dropped");
    check(smt::render_cap_allows(uptime + 100 * ns / 1000, uptime, uptime, ns, 10, 250),
          "nanosecond clock after 40 days of uptime, 100 ms after a frame: drawn");
    check(smt::render_cap_allows(uptime + 251 * ns / 1000, uptime, uptime + 200 * ns / 1000, ns, 10, 250),
          "nanosecond clock, 251 ms after the last tick: not running");

    const auto engine_render_frame = reinterpret_cast<SysvRenderFrame>(fake.at(fixture.render_frame.rva));
    smt::original_render_frame = reinterpret_cast<smt::RenderFrame>(fake.at(fixture.render_frame.rva));
    smt::original_micro_update = &fake_micro_update;

    smt::configure_render_cap(layout);
    tick();
    render();
    const int monotonic_first = draws;
    render();
    check(draws == monotonic_first, "default monotonic clock: a frame right after a drawn one is dropped while running");
    sleep_ms(120);
    render();
    check(draws == monotonic_first + 1, "default monotonic clock: 120 ms later, still running, the next frame is drawn");
    sleep_ms(300);
    render();
    render();
    check(draws == monotonic_first + 3, "default monotonic clock: 300 ms after the last tick, every frame is drawn");
    const int before_fake_clock = draws;
    check(ticks == 1 && wrong_state == 0, "the micro update entry forwards the game state it was given");

    smt::configure_render_cap(layout, &fake_clock, hz);
    app[app_gate] = 0;
    for (int i = 0; i < 50; ++i) { now_ms = 1000 + i; render(); }
    check(draws - before_fake_clock == 50, "paused: every frame is drawn by the engine's own RenderFrame");
    check(app[app_gate] == 0 && fake.value<unsigned char>(rva_saved_flag) == 0 &&
          fake.value<unsigned char>(rva_drawing_flag) == 0,
          "RenderFrame sets its gate byte and both flag bytes while drawing and restores them");
    const double slack = fake.value<double>(rva_frame_slack);
    check(slack == frame_budget - draw_seconds + present_seconds,
          "RenderFrame stores the frame slack from the double the elapsed-time routine returns in xmm0");

    int asked = 0, expected = 0;
    std::uint64_t last_drawn = 1049;
    const int running_from = draws;
    for (std::uint64_t t = 2000; t < 4000; t += 5) {
        now_ms = t;
        if (t % 50 == 0) tick();
        ++asked;
        if (t - last_drawn >= 100) { ++expected; last_drawn = t; }
        render();
    }
    check(ticks == 41 && wrong_state == 0, "every tick reaches the engine's micro update with its game state");
    if (draws - running_from != expected)
        std::fprintf(stderr, "drawn %d, expected %d, asked %d, detour dropped %llu drawn %llu\n", draws - running_from,
                     expected, asked, static_cast<unsigned long long>(smt::render_cap_dropped()),
                     static_cast<unsigned long long>(smt::render_cap_drawn()));
    check(draws - running_from == expected && expected >= 19 && expected <= 21, "running: at most 10 frames a second");
    check(smt::render_cap_dropped() == static_cast<std::uint64_t>(asked - expected),
          "every other frame is dropped and counted");
    const int before_tail = draws;
    for (std::uint64_t t = 4000; t <= 4200; t += 5) { now_ms = t; render(); }
    check(draws - before_tail <= 3, "within the running window the cap still holds");
    const int resumed = draws;
    for (std::uint64_t t = 4205; t < 4300; t += 5) { now_ms = t; render(); }
    check(draws - resumed == 19, "after the window, paused again: every frame is drawn");
    check(views == draws && flushes == draws && misplaced == 0,
          "every drawn frame ran the engine's RenderFrame to the end: draw, view and flush, with SysV arguments");
    check(timer_reads == 2 * draws, "RenderFrame times each drawn frame and none for a dropped one");
    {
        smt::RenderCapLayout short_window = layout;
        short_window.running_window_ms = 50;
        smt::configure_render_cap(short_window, &fake_clock, hz);
        now_ms = 10000; tick();
        now_ms = 10010; render();
        const int at = draws;
        now_ms = 10060; render();
        check(draws == at + 1, "60 ms after the tick with a 50 ms window: not running, drawn");
        ++mutations;
    }
    const int unhooked = draws;
    engine_render_frame();
    check(draws == unhooked + 1 && misplaced == 0, "RenderFrame called directly, as the unhooked engine does, draws");
    std::printf("PASS: render cap on %s: RenderFrame %#llx and micro update %#llx fingerprints (%u gated call sites)%s; "
                "the engine's RenderFrame at its RVA behind the production detour drew %d frames (paused all, running %d "
                "of %d asked, resumed all) with the monotonic clock and a fake one; %d mutations caught.\n",
                build->id, static_cast<unsigned long long>(fixture.render_frame.rva),
                static_cast<unsigned long long>(fixture.micro_update.rva), layout.call_sites,
                adapter_offers ? ", equal to the build's adapter" : "; the build's adapter does not offer render_cap yet",
                draws, expected, asked, mutations);
    return 0;
}
