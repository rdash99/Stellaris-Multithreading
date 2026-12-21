#include "build_adapter.hpp"
#include "dll_files.hpp"
#include "tick_batch.hpp"
#include <algorithm>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

namespace smt {
__attribute__((weak)) void append_dll_log(const char*) noexcept {}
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

    bool names(std::uint64_t target, bool branch) const {
        return std::any_of(externals.begin(), externals.end(), [&](const External& e) {
            return e.target == target && (e.kind == external_rip) != branch;
        });
    }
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
        check(e.kind < external_fs && e.displacement + 4 <= size, "external record, none thread-local");
        routine.externals.push_back(e);
    }
    return routine;
}

constexpr std::uint64_t text_begin = 0x800000, text_end = 0x3829661, image_span = 0x5610000;
constexpr unsigned char breakpoint = 0xcc;

struct StandIn { std::uint64_t rva; const void* function; };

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

    void place(const FixtureRoutine& routine) { place(routine.rva, routine.code.data(), routine.code.size()); }

    void stub(const StandIn& stand_in) {
        unsigned char code[12] = {0x48, 0xb8};
        std::memcpy(code + 2, &stand_in.function, 8);
        code[10] = 0xff;
        code[11] = 0xe0;
        place(stand_in.rva, code, sizeof code);
    }

    template <std::size_t Count> void connect(const FixtureRoutine& routine, const StandIn (&stand_ins)[Count]) {
        for (const StandIn& stand_in : stand_ins) {
            check(routine.names(stand_in.rva, true), "the routine calls every engine routine the test stands in for");
            stub(stand_in);
        }
        for (const External& e : routine.externals) {
            if (e.kind == external_rip || is_placed(e.target)) continue;
            place(e.target, &breakpoint, 1);
        }
    }

    void text_protection(int protection) {
        check(mprotect(base_ + text_begin, text_end - text_begin, protection) == 0, "protect the fake text");
    }

    void flip(std::uint64_t rva) {
        text_protection(PROT_READ | PROT_WRITE);
        *at(rva) ^= 0x01;
        text_protection(PROT_READ | PROT_EXEC);
    }

private:
    bool is_placed(std::uint64_t rva) const {
        return std::any_of(placed_.begin(), placed_.end(), [&](const auto& p) { return p.first == rva; });
    }

    unsigned char* base_ = nullptr;
    std::vector<std::pair<std::uint64_t, std::size_t>> placed_;
};

FakeImage* image = nullptr;

void report_unprovided_call(int, siginfo_t*, void* context) {
    const auto stopped = static_cast<std::uint64_t>(static_cast<ucontext_t*>(context)->uc_mcontext.gregs[REG_RIP]) - 1;
    char line[96];
    const int length = std::snprintf(line, sizeof line, "FAIL: the engine called a routine the test did not provide: %#llx\n",
                                     static_cast<unsigned long long>(stopped - reinterpret_cast<std::uint64_t>(image->at(0))));
    if (write(STDERR_FILENO, line, static_cast<std::size_t>(length)) < 0) _exit(3);
    _exit(1);
}

void stop_at_unprovided_calls() {
    struct sigaction action{};
    action.sa_sigaction = &report_unprovided_call;
    action.sa_flags = SA_SIGINFO;
    check(sigaction(SIGTRAP, &action, nullptr) == 0, "watch for calls the test does not provide");
}

template <typename EngineSignature, typename Entry> EngineSignature as_engine_sees(Entry* entry) {
    return reinterpret_cast<EngineSignature>(reinterpret_cast<void*>(entry));
}

template <typename T> T field(const void* object, std::size_t offset) {
    T value;
    std::memcpy(&value, static_cast<const unsigned char*>(object) + offset, sizeof value);
    return value;
}

template <typename T> void set_field(void* object, std::size_t offset, T value) {
    std::memcpy(static_cast<unsigned char*>(object) + offset, &value, sizeof value);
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

struct Fixture {
    smt::TickBatchLayout layout{};
    FixtureRoutine check_tick, turn_tick;
    std::vector<float> turn_times;
};

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private tick batch fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTTBL01", 8), "fixture header");
    Fixture fixture;
    const auto next = [input] { return read_value<std::uint64_t>(input, "layout value"); };
    fixture.layout.game_state_global_rva = next();
    fixture.layout.state_tick_offset = next();
    fixture.layout.idler_speed_offset = next();
    fixture.layout.idler_multiplayer_offset = next();
    fixture.layout.turn_times_rva = next();
    fixture.layout.speed_count = static_cast<std::uint32_t>(next());
    fixture.layout.commands_per_turn_rva = next();
    fixture.layout.ticks_per_turn_rva = next();
    fixture.layout.ai_tick = static_cast<std::uint32_t>(next());
    fixture.layout.day_ticks = static_cast<std::uint32_t>(next());
    fixture.check_tick = read_routine(input);
    fixture.turn_tick = read_routine(input);
    check(fixture.layout.speed_count >= 1 && fixture.layout.speed_count <= 16, "speed count");
    for (std::uint32_t i = 0; i < fixture.layout.speed_count; ++i)
        fixture.turn_times.push_back(read_value<float>(input, "turn time"));
    check(std::fgetc(input) == EOF, "no trailing fixture data");
    std::fclose(input);
    return fixture;
}

bool same_layout(const smt::TickBatchLayout& a, const smt::TickBatchLayout& b) {
    return a.game_state_global_rva == b.game_state_global_rva && a.state_tick_offset == b.state_tick_offset &&
           a.idler_speed_offset == b.idler_speed_offset && a.idler_multiplayer_offset == b.idler_multiplayer_offset &&
           a.turn_times_rva == b.turn_times_rva && a.speed_count == b.speed_count &&
           a.commands_per_turn_rva == b.commands_per_turn_rva && a.ticks_per_turn_rva == b.ticks_per_turn_rva &&
           a.ai_tick == b.ai_tick && a.day_ticks == b.day_ticks;
}

constexpr std::uint64_t rva_view = 0xb86980, rva_network = 0x977c60, rva_multiplayer = 0xb82d20, rva_ticks_played = 0xb96f70,
                        rva_new = 0x801f30, rva_post = 0xb86870, rva_min_players = 0x47eb320;
constexpr std::size_t state_running = 0xa0, state_players = 0x18, state_player_count = 0x24, state_day = 0xc4,
                      player_ticks = 0x4c, view_ready = 0xa08, network_lag_limit = 0x370, idler_stopped = 0x594;
constexpr std::int32_t engine_commands_per_turn = 2;

smt::TickBatchLayout layout;
alignas(16) unsigned char state[0x200], view[0xb00], network[0x400], players[0x68 * 4];
int posted = 0;

void* stand_in_view() { return view; }
void* stand_in_network() { return network; }
bool stand_in_multiplayer(void* idler) { return field<unsigned char>(idler, layout.idler_multiplayer_offset) != 0; }
int stand_in_ticks_played(void* played) {
    check(played == state, "CheckTick counts the ticks of the global game state");
    return field<std::int32_t>(state, state_day) * 10 + field<std::int32_t>(state, layout.state_tick_offset);
}
void stand_in_post(void* command, int immediate) {
    check(command && immediate == 0, "CheckTick posts a tick command");
    ++posted;
    std::free(command);
}

struct Idler {
    alignas(16) unsigned char bytes[0xc00] = {};
    explicit Idler(std::int32_t speed) { set_field(bytes, layout.idler_speed_offset, speed); }
};

std::int32_t tick_of_day() { return field<std::int32_t>(state, layout.state_tick_offset); }
void set_tick(std::int32_t tick) { set_field(state, layout.state_tick_offset, tick); }

using SysvCheckTick = bool (*)(void*, float);

int frame(SysvCheckTick check_tick, Idler& idler, int& days, bool within_batch) {
    posted = 0;
    const std::int32_t start = tick_of_day();
    const std::int32_t limit = start < 4 ? 4 : 10;
    const bool queued = check_tick(idler.bytes, 1.0f / 60);
    check(!posted || queued, "CheckTick answers true when it queues ticks");
    for (int i = 0; i < posted; ++i) {
        std::int32_t tick = tick_of_day() + 1;
        check(!within_batch || tick <= limit, "no batch runs past the AI tick or the day tick");
        if (tick == 10) {
            tick = 0;
            ++days;
        }
        set_tick(tick);
    }
    return posted;
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    layout = fixture.layout;
    check(layout.ai_tick == 4 && layout.day_ticks == 10 && layout.speed_count == 5, "reviewed AI tick, day length and speeds");
    set_routine(layout.check_tick, fixture.check_tick);
    set_routine(layout.turn_tick, fixture.turn_tick);
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    const bool adapter_offers = build->features & smt::tick_batch;
    if (adapter_offers)
        check(same_routine(build->tick_batch.check_tick, fixture.check_tick) &&
              same_routine(build->tick_batch.turn_tick, fixture.turn_tick) && same_layout(build->tick_batch, layout),
              "the build's adapter holds the fixture's layout");
    for (std::uint64_t global : {layout.game_state_global_rva, layout.turn_times_rva, layout.commands_per_turn_rva,
                                 layout.ticks_per_turn_rva, static_cast<std::uintptr_t>(rva_min_players)})
        check(fixture.check_tick.names(global, false), "CheckTick reads every global the test provides");

    FakeImage fake;
    image = &fake;
    stop_at_unprovided_calls();
    fake.place(fixture.check_tick);
    fake.place(fixture.turn_tick);
    fake.connect(fixture.check_tick, {{rva_view, reinterpret_cast<const void*>(&stand_in_view)},
                                      {rva_network, reinterpret_cast<const void*>(&stand_in_network)},
                                      {rva_multiplayer, reinterpret_cast<const void*>(&stand_in_multiplayer)},
                                      {rva_ticks_played, reinterpret_cast<const void*>(&stand_in_ticks_played)},
                                      {rva_new, reinterpret_cast<const void*>(&std::malloc)},
                                      {rva_post, reinterpret_cast<const void*>(&stand_in_post)}});
    std::memcpy(fake.at(layout.turn_times_rva), fixture.turn_times.data(), 4 * fixture.turn_times.size());

    unsigned char* base = fake.at(0);
    smt::BuildAdapter local{};
    local.tick_batch = layout;
    int refusals = 0;
    check(!smt::tick_batch_routines_match(base, local), "data memory is refused");
    fake.text_protection(PROT_READ | PROT_EXEC);
    check(smt::tick_batch_routines_match(base, local), "both routines match their reviewed bytes at their RVAs");
    for (std::uint64_t at : {fixture.check_tick.rva, fixture.check_tick.rva + fixture.check_tick.code.size() / 2,
                             fixture.turn_tick.rva + fixture.turn_tick.code.size() / 2}) {
        fake.flip(at);
        check(!smt::tick_batch_routines_match(base, local), "a modified routine is refused");
        fake.flip(at);
        ++refusals;
    }
    check(smt::tick_batch_routines_match(base, local), "restored routines match again");
    smt::BuildAdapter no_ai_tick = local, long_day = local, no_define = local;
    no_ai_tick.tick_batch.ai_tick = 0;
    long_day.tick_batch.day_ticks = 11;
    no_define.tick_batch.commands_per_turn_rva = 0;
    for (const smt::BuildAdapter* off : {&no_ai_tick, &long_day, &no_define}) {
        check(!smt::tick_batch_routines_match(base, *off), "a layout the hook does not read is refused");
        ++refusals;
    }

    check(smt::tick_batch_size(0.0f, false, 1, 0, 4, 10) == 4 && smt::tick_batch_size(0.0f, false, 1, 3, 4, 10) == 1 &&
          smt::tick_batch_size(0.0f, false, 1, 4, 4, 10) == 6 && smt::tick_batch_size(0.0f, false, 1, 9, 4, 10) == 1,
          "batches end at the AI tick and the day tick");
    check(!smt::tick_batch_size(0.04f, false, 1, 0, 4, 10) && !smt::tick_batch_size(0.0f, true, 1, 0, 4, 10) &&
          !smt::tick_batch_size(0.0f, false, 2, 0, 4, 10) && !smt::tick_batch_size(0.0f, false, 1, 10, 4, 10) &&
          !smt::tick_batch_size(0.0f, false, 1, -1, 4, 10),
          "slower speeds, multiplayer, ticks_per_turn and odd ticks keep the engine's count");

    view[view_ready] = 1;
    state[state_running] = 1;
    set_field(state, state_player_count, std::int32_t{1});
    set_field(state, state_players, static_cast<void*>(players));
    set_field(network, network_lag_limit, std::int32_t{30});
    fake.value<void*>(layout.game_state_global_rva) = state;
    fake.value<std::int32_t>(layout.ticks_per_turn_rva) = 1;
    auto& define = fake.value<std::int32_t>(layout.commands_per_turn_rva);
    define = engine_commands_per_turn;

    smt::original_check_tick = reinterpret_cast<smt::CheckTick>(fake.at(layout.check_tick.rva));
    smt::configure_tick_batch(layout, smt::tick_batch_globals(base, layout));
    const auto engine_tick = reinterpret_cast<SysvCheckTick>(fake.at(layout.check_tick.rva));
    const auto hooked_tick = as_engine_sees<SysvCheckTick>(&smt::check_tick_entry);

    Idler fastest(4);
    int days = 0, engine_frames = 0, hooked_frames = 0;
    for (; days < 30; ++engine_frames)
        check(frame(engine_tick, fastest, days, false) == 2, "the engine queues 2 ticks a frame");
    check(engine_frames == 150, "the engine takes 5 frames a day");
    set_tick(0);
    for (days = 0; days < 30; ++hooked_frames) {
        check(frame(hooked_tick, fastest, days, true) == (hooked_frames % 2 ? 6 : 4), "batches of 4 then 6 ticks");
        check(define == engine_commands_per_turn, "NUM_COMMANDS_PER_TURN is restored after every call");
    }
    check(hooked_frames == 60 && smt::tick_batches() == 60, "the hook takes 2 frames a day, each counted as a batch");
    for (std::int32_t start = 0; start < 10; ++start) {
        set_tick(start);
        check(frame(hooked_tick, fastest, days, true) == (start < 4 ? 4 - start : 10 - start),
              "from any tick, up to the next AI or day tick");
    }

    int slow_ticks = 0;
    for (std::int32_t speed = 0; speed < 4; ++speed) {
        for (float frame_seconds : {1.0f / 60, 0.5f}) {
            std::vector<int> queued[2];
            for (int hooked = 0; hooked < 2; ++hooked) {
                Idler idler(speed);
                set_tick(3);
                for (int f = 0; f < 120; ++f) {
                    posted = 0;
                    (hooked ? hooked_tick : engine_tick)(idler.bytes, frame_seconds);
                    queued[hooked].push_back(posted);
                    slow_ticks += posted;
                    set_tick((tick_of_day() + posted) % 10);
                }
            }
            check(queued[0] == queued[1], "slower speeds queue exactly what the engine queues");
        }
    }
    check(slow_ticks > 0, "slower speeds do queue ticks");

    const std::uint64_t batches = smt::tick_batches();
    Idler multiplayer(4);
    multiplayer.bytes[layout.idler_multiplayer_offset] = 1;
    set_tick(0);
    check(frame(hooked_tick, multiplayer, days, false) == 2, "a multiplayer idler keeps the engine's 2");
    set_field(state, state_day, std::int32_t{50});
    set_field(players, player_ticks, std::int32_t{1});
    check(frame(engine_tick, multiplayer, days, false) == 0 && frame(hooked_tick, multiplayer, days, false) == 0,
          "a multiplayer idler still waits for a lagging player");
    set_field(state, state_day, std::int32_t{0});

    Idler stopped(4);
    stopped.bytes[idler_stopped] = 1;
    check(frame(hooked_tick, stopped, days, false) == 0 && define == engine_commands_per_turn, "a stopped queue queues nothing");

    fake.value<void*>(layout.game_state_global_rva) = nullptr;
    posted = 0;
    check(!hooked_tick(fastest.bytes, 0.1f) && !posted && define == engine_commands_per_turn, "without a game nothing is queued");
    fake.value<void*>(layout.game_state_global_rva) = state;

    Idler unknown_speed(5);
    set_tick(0);
    const int engine_unknown = frame(engine_tick, unknown_speed, days, false);
    set_tick(0);
    check(engine_unknown == 2 && frame(hooked_tick, unknown_speed, days, false) == 2 && define == engine_commands_per_turn,
          "a speed beyond the table keeps the engine's count");
    check(smt::tick_batches() == batches, "none of these frames counted as a batch");

    std::printf("PASS: tick batch on %s: the engine's CheckTick %#llx at its RVA behind the production detour, 30 days in %d "
                "engine frames and %d hooked frames (batches 4/6), slower speeds and multiplayer unchanged, define restored "
                "every call; HandleTurnTick %#llx fingerprinted%s; %d refusals\n",
                build->id, static_cast<unsigned long long>(fixture.check_tick.rva), engine_frames, hooked_frames,
                static_cast<unsigned long long>(fixture.turn_tick.rva),
                adapter_offers ? "; layout equal to the build's adapter" : "; the build's adapter does not offer the feature yet",
                refusals);
    return 0;
}
