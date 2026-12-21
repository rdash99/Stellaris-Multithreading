#include "build_adapter.hpp"
#include "dll_files.hpp"
#include "mega_afford_cache.hpp"
#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <thread>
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

struct Fixture { FixtureRoutine can_afford, find_best; };

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private mega afford cache fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTMAL01", 8), "fixture header");
    Fixture fixture;
    fixture.can_afford = read_routine(input);
    fixture.find_best = read_routine(input);
    check(std::fgetc(input) == EOF, "no trailing fixture data");
    std::fclose(input);
    return fixture;
}

constexpr std::uint64_t rva_resource_count = 0x28a5a40, rva_memset = 0x8002b0, rva_cost_with_reason = 0x1bd1060,
                        rva_cost = 0x13fa9c0, rva_country_module = 0x14836d0;
constexpr std::uint64_t rva_list_systems = 0x1043d40, rva_random_default = 0x348d110, rva_random_seeded = 0x348d140,
                        rva_paths_create = 0x16c3680, rva_paths_fill = 0x16bfe10, rva_country_of = 0x1846930,
                        rva_score = 0x18d83f0, rva_paths_destroy = 0xa4b5f0, rva_delete_array = 0x801660,
                        rva_search_range = 0x4b14268, rva_invalid_position = 0x3af75e0;
constexpr std::size_t country_id = 0x20, country_scope = 0x3620, type_potential = 0x24a0, module_afford_slot = 0xc0 / 8,
                      minister_owner_slot = 0x38 / 8;
constexpr int resource_count = 4, full_cost = 100000, search_range = 77, country_count = 3;

struct Country {
    alignas(16) unsigned char bytes[0x3700];
    std::int64_t stock[resource_count];
};
struct Module { void** vtable; Country* country; };
struct Type { alignas(16) unsigned char bytes[0x2600]; };

Country countries[country_count];
Module modules[country_count];
Type types[40];
void* module_vtable[32];
std::atomic<int> cost_builds{0}, reasoned_cost_builds{0};

std::int64_t cost_of(const void* type, std::uint32_t country, int resource) {
    const auto index = static_cast<const Type*>(type) - types;
    return (index * 37 + country * 11 + resource * 101) % 400;
}

void fill_cost(const void* context, void* table) {
    const auto country = field<std::uint32_t>(context, 0);
    const auto* type = field<const void*>(context, 0x10);
    const auto* scope = field<const unsigned char*>(context, 8);
    const Country* owner = nullptr;
    for (const Country& candidate : countries)
        if (field<std::uint32_t>(candidate.bytes, country_id) == country) owner = &candidate;
    check(owner && scope == owner->bytes + country_scope, "CanAfford prices the type for the country it was given");
    void* view = field<void*>(table, 0);
    check(field<std::int32_t>(view, 8) == resource_count, "CanAfford sizes its cost table from the resource count");
    auto* amounts = field<std::int64_t*>(view, 0);
    for (int i = 0; i < resource_count; ++i) {
        check(amounts[i] == 0, "CanAfford clears its cost table");
        amounts[i] = cost_of(type, country, i);
    }
}

int stand_in_resource_count() { return resource_count; }

void stand_in_cost(const void* context, void* table, int scale, int flags) {
    check(scale == full_cost && flags == 0, "CanAfford asks for the full cost");
    cost_builds.fetch_add(1);
    fill_cost(context, table);
}

void stand_in_cost_with_reason(const void* context, void* table, void* why) {
    check(why != nullptr, "the reason reaches the cost builder");
    reasoned_cost_builds.fetch_add(1);
    fill_cost(context, table);
}

Module* stand_in_country_module(Country* country) { return &modules[country - countries]; }

bool stand_in_module_afford(Module* self, const void* table, void*) {
    const auto* amounts = field<const std::int64_t*>(field<void*>(table, 0), 0);
    for (int i = 0; i < resource_count; ++i)
        if (self->country->stock[i] < amounts[i]) return false;
    return true;
}

struct Search {
    void* owner_vtable[8] = {};
    void* owner[1] = {owner_vtable};
    void* minister[2] = {nullptr, owner};
    int country = 0, systems = 0, asked_types = 0;
    bool two_countries = false, ask_reason = false, ask_on_another_thread = false;
    std::vector<int> answers;
    unsigned char result[0x40] = {};
    std::int64_t score = 0;
    int builder = 0, origin = 0;
    std::uint32_t seed = 0;
    int scored = 0;
};

thread_local Search* running = nullptr;
std::atomic<int> searches{0};
smt::MegaCanAfford volatile engine_calls_can_afford = &smt::mega_can_afford_entry;

void stand_in_list_systems(void* list, void* builder, int range) {
    check(builder == &running->builder, "argument 4 reaches the search's list of systems");
    check(range == search_range, "the search lists systems within its define");
    auto* entries = static_cast<std::uint64_t*>(std::calloc(static_cast<std::size_t>(running->systems) + 1, 16));
    for (int i = 0; i < running->systems; ++i) entries[2 * i] = 0x5000 + static_cast<std::uint64_t>(i);
    set_field(list, 8, entries);
    set_field(list, 0x14, static_cast<std::int32_t>(running->systems));
}

void stand_in_random_default(void* random, int value) {
    check(value == 1, "the search default-constructs its random state");
    set_field(random, 0, std::uint32_t{0});
}

void stand_in_random_seeded(void* random, std::uint32_t seed) {
    check(seed == running->seed, "argument 6, the seed, reaches the search's own random state");
    set_field(random, 0, seed);
}

void stand_in_paths_create(void* paths) { std::memset(paths, 0, 0x70); }
void stand_in_paths_fill(void*, void* builder) { check(builder == &running->builder, "argument 4 reaches the search's paths"); }
void stand_in_paths_destroy(void*) {}
void* stand_in_minister_owner(void* owner) {
    check(owner == running->owner, "argument 2, the minister, reaches the search");
    return owner;
}
void* stand_in_country_of(void* owner) {
    check(owner == running->owner, "the search asks for its minister's country");
    return countries[running->country].bytes;
}

void stand_in_score(void* minister, void* type, void*, void* country, std::uint64_t system, std::uint32_t* random, void* origin,
                    std::int64_t* score, void* result, void* potential) {
    Search& search = *running;
    check(minister == search.minister && type == types[0].bytes && country == countries[search.country].bytes &&
          system == 0x5000 + static_cast<std::uint64_t>(search.scored),
          "each system is scored for the search's minister, type and country");
    check(origin == &search.origin && score == &search.score && result == search.result &&
          potential == types[0].bytes + type_potential, "arguments 1, 5 and 7 reach the scoring");
    check(*random == search.seed + static_cast<std::uint32_t>(search.scored), "one random state runs through the search");
    ++*random;
    char why[32];
    for (int t = 0; t < search.asked_types; ++t) {
        const int asked = search.two_countries && (search.scored + t) % 2 ? (search.country + 2) % country_count : search.country;
        const auto ask = [&] {
            search.answers.push_back(engine_calls_can_afford(types[t].bytes, countries[asked].bytes, search.ask_reason ? why : nullptr));
        };
        if (search.ask_on_another_thread) std::thread(ask).join();
        else ask();
    }
    ++search.scored;
    *score += 1;
}

struct Request {
    int country, systems, asked_types;
    bool two_countries = false, ask_reason = false, ask_on_another_thread = false;
};

using SysvFindBest = void* (*)(void*, void*, void*, void*, void*, std::uint32_t, std::int64_t*);

std::vector<int> run_search(const Request& request) {
    Search search;
    search.owner_vtable[minister_owner_slot] = reinterpret_cast<void*>(&stand_in_minister_owner);
    search.country = request.country;
    search.systems = request.systems;
    search.asked_types = request.asked_types;
    search.two_countries = request.two_countries;
    search.ask_reason = request.ask_reason;
    search.ask_on_another_thread = request.ask_on_another_thread;
    search.seed = 0x90000000u + static_cast<std::uint32_t>(request.systems);
    running = &search;
    searches.fetch_add(1);
    const auto engine_calls_find_best = as_engine_sees<SysvFindBest>(&smt::mega_find_best_entry);
    void* returned = engine_calls_find_best(search.result, search.minister, types[0].bytes, &search.builder, &search.origin,
                                            search.seed, &search.score);
    running = nullptr;
    check(returned == search.result, "the search's hidden result pointer comes back in rax");
    check(search.scored == request.systems && search.score == request.systems, "the search scored every system");
    check(field<std::int32_t>(search.result, 0x28) == -1, "the search wrote its result through the hidden pointer");
    return search.answers;
}

using CanAfford = bool (*)(const void*, const void*, void*);
CanAfford engine_can_afford = nullptr;

std::vector<int> reference(const Request& request) {
    std::vector<int> answers;
    for (int s = 0; s < request.systems; ++s)
        for (int t = 0; t < request.asked_types; ++t) {
            const int asked = request.two_countries && (s + t) % 2 ? (request.country + 2) % country_count : request.country;
            answers.push_back(engine_can_afford(types[t].bytes, countries[asked].bytes, nullptr));
        }
    return answers;
}

void set_stock(int country, std::initializer_list<std::int64_t> stock) {
    std::copy(stock.begin(), stock.end(), countries[country].stock);
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    const bool adapter_offers = build->features & smt::mega_afford_cache;
    if (adapter_offers)
        check(same_routine(build->mega_afford_cache.can_afford, fixture.can_afford) &&
              same_routine(build->mega_afford_cache.find_best, fixture.find_best), "the build's adapter holds the fixture's routines");
    smt::BuildAdapter local{};
    set_routine(local.mega_afford_cache.can_afford, fixture.can_afford);
    set_routine(local.mega_afford_cache.find_best, fixture.find_best);

    FakeImage fake;
    image = &fake;
    stop_at_unprovided_calls();
    fake.place(fixture.can_afford);
    fake.place(fixture.find_best);
    fake.connect(fixture.can_afford, {{rva_resource_count, reinterpret_cast<const void*>(&stand_in_resource_count)},
                                      {rva_memset, reinterpret_cast<const void*>(&std::memset)},
                                      {rva_cost, reinterpret_cast<const void*>(&stand_in_cost)},
                                      {rva_cost_with_reason, reinterpret_cast<const void*>(&stand_in_cost_with_reason)},
                                      {rva_country_module, reinterpret_cast<const void*>(&stand_in_country_module)}});
    fake.connect(fixture.find_best, {{rva_list_systems, reinterpret_cast<const void*>(&stand_in_list_systems)},
                                     {rva_random_default, reinterpret_cast<const void*>(&stand_in_random_default)},
                                     {rva_random_seeded, reinterpret_cast<const void*>(&stand_in_random_seeded)},
                                     {rva_paths_create, reinterpret_cast<const void*>(&stand_in_paths_create)},
                                     {rva_paths_fill, reinterpret_cast<const void*>(&stand_in_paths_fill)},
                                     {rva_country_of, reinterpret_cast<const void*>(&stand_in_country_of)},
                                     {rva_score, reinterpret_cast<const void*>(&stand_in_score)},
                                     {rva_paths_destroy, reinterpret_cast<const void*>(&stand_in_paths_destroy)},
                                     {rva_delete_array, reinterpret_cast<const void*>(&std::free)}});
    check(fixture.find_best.names(rva_search_range, false) && fixture.find_best.names(rva_invalid_position, false),
          "the search reads the globals the test provides");
    fake.value<std::int32_t>(rva_search_range) = search_range;

    unsigned char* base = fake.at(0);
    int refusals = 0;
    check(!smt::mega_afford_routines_match(base, local), "data memory is refused");
    fake.text_protection(PROT_READ | PROT_EXEC);
    check(smt::mega_afford_routines_match(base, local), "both routines match their reviewed bytes at their RVAs");
    for (std::uint64_t at : {fixture.can_afford.rva, fixture.can_afford.rva + fixture.can_afford.code.size() - 1,
                             fixture.find_best.rva + fixture.find_best.code.size() / 2}) {
        fake.flip(at);
        check(!smt::mega_afford_routines_match(base, local), "a modified routine is refused");
        fake.flip(at);
        ++refusals;
    }
    check(smt::mega_afford_routines_match(base, local), "restored routines match again");
    {
        smt::BuildAdapter same = local;
        same.mega_afford_cache.find_best = same.mega_afford_cache.can_afford;
        check(!smt::mega_afford_routines_match(base, same), "one routine named twice is refused");
        ++refusals;
    }

    module_vtable[module_afford_slot] = reinterpret_cast<void*>(&stand_in_module_afford);
    for (int i = 0; i < country_count; ++i) {
        set_field(countries[i].bytes, country_id, static_cast<std::uint32_t>(11 * (i + 1)));
        modules[i] = {module_vtable, &countries[i]};
    }
    set_stock(0, {500, 300, 0, 50});
    set_stock(1, {50, 50, 50, 50});
    set_stock(2, {10000, 10000, 10000, 10000});
    engine_can_afford = reinterpret_cast<CanAfford>(fake.at(fixture.can_afford.rva));
    smt::original_mega_can_afford = reinterpret_cast<smt::MegaCanAfford>(fake.at(fixture.can_afford.rva));
    smt::original_mega_find_best = reinterpret_cast<smt::MegaFindBest>(fake.at(fixture.find_best.rva));
    smt::configure_mega_afford_cache();

    int affordable = 0;
    for (int country = 0; country < country_count; ++country)
        for (int answer : reference({country, 1, 6})) affordable += answer;
    check(affordable > 0 && affordable < 18, "the engine's own answers are mixed");

    const auto expected_plain = reference({0, 40, 6});
    int before = cost_builds.load();
    check(run_search({0, 40, 6}) == expected_plain, "a search's answers equal the engine's");
    check(cost_builds.load() - before == 6, "within one search the engine prices each type once");
    check(smt::mega_afford_cached() == 234 && smt::mega_afford_computed() == 6, "234 answers reused, 6 computed");

    const Request two{0, 20, 6, true};
    const auto expected_two = reference(two);
    before = cost_builds.load();
    check(run_search(two) == expected_two, "a search asking about two countries gets each one's answers");
    check(cost_builds.load() - before == 12, "two countries are priced apart, each type once");

    before = cost_builds.load();
    for (int i = 0; i < 10; ++i)
        check(engine_calls_can_afford(types[0].bytes, countries[0].bytes, nullptr) == (expected_plain[0] != 0),
              "outside a search the engine's answer comes back");
    check(cost_builds.load() - before == 10, "outside a search every call reaches the engine");

    before = cost_builds.load();
    const int reasoned_before = reasoned_cost_builds.load();
    run_search({1, 5, 1, false, true});
    check(reasoned_cost_builds.load() - reasoned_before == 5 && cost_builds.load() == before,
          "every call asking for the reason reaches the engine");

    before = cost_builds.load();
    run_search({0, 5, 1, false, false, true});
    check(cost_builds.load() - before == 5, "a thread that is inside no search of its own always asks the engine");

    set_stock(1, {0, 0, 0, 0});
    for (int answer : run_search({1, 3, 6})) check(!answer, "nothing is affordable with an empty stockpile");
    set_stock(1, {100000, 100000, 100000, 100000});
    for (int answer : run_search({1, 3, 6})) check(answer, "the next search sees the stockpile that grew");

    check(run_search({2, 2, 40}) == reference({2, 2, 40}), "past the cache's capacity the answers stay the engine's");
    check(run_search({0, 0, 6}).empty(), "a search without systems asks nothing");

    std::atomic<int> wrong{0};
    const auto search_repeatedly = [&wrong](int country) {
        const auto expected = reference({country, 5, 6});
        for (int i = 0; i < 300; ++i)
            if (run_search({country, 5, 6}) != expected) wrong.fetch_add(1);
    };
    std::thread first(search_repeatedly, 0), second(search_repeatedly, 2);
    first.join();
    second.join();
    check(wrong.load() == 0, "concurrent searches keep their own answers");

    std::printf("PASS: mega afford cache on %s: the engine's FindBestPosition %#llx and CanAfford %#llx at their RVAs behind "
                "the production detours, seven SysV arguments and the hidden result forwarded over %d searches%s; "
                "reused %llu, computed %llu; engine cost builds %d (with reason %d); %d refusals\n",
                build->id, static_cast<unsigned long long>(fixture.find_best.rva),
                static_cast<unsigned long long>(fixture.can_afford.rva), searches.load(),
                adapter_offers ? ", layout equal to the build's adapter" : "; the build's adapter does not offer the feature yet",
                static_cast<unsigned long long>(smt::mega_afford_cached()),
                static_cast<unsigned long long>(smt::mega_afford_computed()), cost_builds.load(), reasoned_cost_builds.load(),
                refusals);
    return 0;
}
