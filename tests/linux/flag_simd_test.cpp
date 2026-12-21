#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "flag_scan.hpp"
#include "smt_api.hpp"
#include <algorithm>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <vector>

namespace {
void check(bool ok, const char* message) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

constexpr std::size_t page = 4096;
constexpr std::uint64_t image_span = 0x5610000;
constexpr std::uint16_t invalid_flag = 0xffff;

struct External { std::uint32_t kind, offset, displacement; std::uint64_t target; };

struct Fixture {
    std::uint64_t rva = 0;
    char sha256[65] = {};
    std::uint64_t dynamic = 0, flag = 0, get_flags = 0, ids = 0, count = 0;
    std::vector<unsigned char> code;
    std::vector<External> externals;
};

template <typename T> T read_value(FILE* input) {
    T value{};
    check(std::fread(&value, sizeof value, 1, input) == 1, "fixture value");
    return value;
}

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private flag scan fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTFLGL1", 8), "fixture header");
    Fixture fixture;
    fixture.rva = read_value<std::uint64_t>(input);
    const auto size = read_value<std::uint32_t>(input);
    check(size > 0 && size < 0x1000 && fixture.rva + size < image_span, "routine bounds");
    check(std::fread(fixture.sha256, 1, 64, input) == 64, "routine digest");
    for (std::uint64_t* field : {&fixture.dynamic, &fixture.flag, &fixture.get_flags, &fixture.ids, &fixture.count})
        *field = read_value<std::uint64_t>(input);
    const auto externals = read_value<std::uint32_t>(input);
    check(externals < 16, "external count");
    fixture.code.resize(size);
    check(std::fread(fixture.code.data(), 1, size, input) == size, "routine bytes");
    for (std::uint32_t i = 0; i < externals; ++i) {
        External e{};
        e.kind = read_value<std::uint32_t>(input);
        e.offset = read_value<std::uint32_t>(input);
        e.displacement = read_value<std::uint32_t>(input);
        e.target = read_value<std::uint64_t>(input);
        fixture.externals.push_back(e);
    }
    check(std::fgetc(input) == EOF, "no trailing fixture data");
    std::fclose(input);
    return fixture;
}

void write_jump(unsigned char* at, const void* target) {
    unsigned char code[14] = {0xff, 0x25};
    std::memcpy(code + 6, &target, 8);
    std::memcpy(at, code, sizeof code);
}

class FakeImage {
public:
    FakeImage(const Fixture& fixture, const void* resolver) {
        void* mapped = mmap(nullptr, image_span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        check(mapped != MAP_FAILED, "map the fake image");
        base_ = static_cast<unsigned char*>(mapped);
        std::memcpy(base_ + fixture.rva, fixture.code.data(), fixture.code.size());
        write_jump(base_ + fixture.externals[0].target, resolver);
        entry_ = fixture.rva;
    }
    ~FakeImage() { munmap(base_, image_span); }
    FakeImage(const FakeImage&) = delete;
    FakeImage& operator=(const FakeImage&) = delete;

    void detour(const void* target) {
        unsigned char* relay = base_ + entry_ + page;
        write_jump(relay, target);
        const std::int32_t distance = static_cast<std::int32_t>(relay - (base_ + entry_ + 5));
        base_[entry_] = 0xe9;
        std::memcpy(base_ + entry_ + 1, &distance, 4);
    }
    void seal() { check(mprotect(base_, image_span, PROT_READ | PROT_EXEC) == 0, "protect the fake image"); }
    void open() { check(mprotect(base_, image_span, PROT_READ | PROT_WRITE) == 0, "open the fake image"); }
    unsigned char* base() const { return base_; }
    unsigned char* entry() const { return base_ + entry_; }
    smt::HasFlag evaluator() const { return reinterpret_cast<smt::HasFlag>(entry()); }

private:
    unsigned char* base_ = nullptr;
    std::uint64_t entry_ = 0;
};

class GuardedIds {
public:
    explicit GuardedIds(std::size_t pages) : bytes_(pages * page) {
        void* mapped = mmap(nullptr, bytes_ + 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(mapped != MAP_FAILED, "map the id array");
        begin_ = static_cast<unsigned char*>(mapped) + page;
        check(mprotect(begin_ - page, page, PROT_NONE) == 0 && mprotect(begin_ + bytes_, page, PROT_NONE) == 0,
              "guard both ends of the id array");
    }
    ~GuardedIds() { munmap(begin_ - page, bytes_ + 2 * page); }
    GuardedIds(const GuardedIds&) = delete;
    GuardedIds& operator=(const GuardedIds&) = delete;

    unsigned char* ending_at_guard(std::size_t count) const { return begin_ + bytes_ - 2 * count; }
    unsigned char* begin() const { return begin_; }
    unsigned char* end() const { return begin_ + bytes_; }

private:
    std::size_t bytes_;
    unsigned char* begin_ = nullptr;
};

template <typename T> void put(unsigned char* at, const T& value) { std::memcpy(at, &value, sizeof value); }

thread_local const void* asked_trigger = nullptr;
thread_local const void* asked_scope = nullptr;
thread_local unsigned container_requests = 0;
thread_local unsigned resolver_calls = 0;
thread_local std::uint32_t resolved_id = 0;
thread_local const void* resolver_arguments[4];
std::size_t string_object = 0;

unsigned char* get_flags(const void* trigger, void* scope) {
    asked_trigger = trigger;
    asked_scope = scope;
    ++container_requests;
    return *static_cast<unsigned char**>(scope);
}

unsigned char* quiet_get_flags(const void*, void* scope) { return *static_cast<unsigned char**>(scope); }

std::uint32_t resolve_dynamic(const void* scope, const void* target, const void* name, const void* location, bool report) {
    ++resolver_calls;
    resolver_arguments[0] = scope;
    resolver_arguments[1] = target;
    resolver_arguments[2] = name;
    resolver_arguments[3] = location;
    check(report, "the engine asks for its error report");
    return resolved_id;
}

unsigned null_container_calls = 0;
bool stand_in_original(const void*, void*) {
    ++null_container_calls;
    return true;
}

struct Trigger {
    explicit Trigger(const Fixture& fixture, unsigned char* (*container)(const void*, void*) = &get_flags) : fixture_(fixture) {
        table_[fixture.get_flags / 8] = reinterpret_cast<const void*>(container);
        put(object_, static_cast<const void*>(table_));
    }
    void fixed(std::uint16_t id) {
        put(object_ + fixture_.dynamic, std::uint64_t{0});
        put(object_ + fixture_.flag, id);
    }
    void dynamic(std::uint64_t name_size) {
        put(object_ + fixture_.dynamic, name_size);
        put(object_ + fixture_.flag, std::uint16_t{0x1234});
    }
    const void* get() const { return object_; }
    const unsigned char* bytes() const { return object_; }

private:
    const Fixture& fixture_;
    const void* table_[64] = {};
    alignas(16) unsigned char object_[0x400] = {};
};

struct Container {
    explicit Container(const Fixture& fixture) : fixture_(fixture) { std::memset(object_, 0xa5, sizeof object_); }
    void hold(const void* ids, std::int32_t count) {
        put(object_ + fixture_.ids, ids);
        put(object_ + fixture_.count, count);
    }
    void* scope() { return &link_; }

private:
    const Fixture& fixture_;
    alignas(16) unsigned char object_[0x80];
    unsigned char* link_ = object_;
};

bool reference(const unsigned char* ids, std::int32_t count, std::uint16_t id) {
    for (std::int32_t i = 0; i < count; ++i) {
        std::uint16_t held;
        std::memcpy(&held, ids + 2 * static_cast<std::size_t>(i), 2);
        if (held == id) return true;
    }
    return false;
}

struct Comparison {
    const Fixture& fixture;
    smt::HasFlag engine;
    std::uint64_t cases = 0, found = 0;

    void answer(Trigger& trigger, Container& container, const unsigned char* ids, std::int32_t count, std::uint16_t id) {
        trigger.fixed(id);
        container.hold(ids, count);
        const bool expected = engine(trigger.get(), container.scope());
        const unsigned before = container_requests;
        asked_trigger = asked_scope = nullptr;
        const bool given = smt::has_flag_entry(trigger.get(), container.scope());
        check(given == expected, "the replacement answers as the engine's evaluator");
        check(container_requests == before + 1 && asked_trigger == trigger.get() && asked_scope == container.scope(),
              "the replacement asks the trigger for its container once, with the engine's arguments");
        check(expected == reference(ids, count, id), "the engine answers whether the id is among the first count ids");
        ++cases;
        found += expected;
    }
};

void every_count_and_position(Comparison& comparison) {
    Trigger trigger(comparison.fixture);
    Container container(comparison.fixture);
    GuardedIds memory(1);
    for (int count = 0; count <= 70; ++count) {
        unsigned char* ids = memory.ending_at_guard(static_cast<std::size_t>(count));
        for (int i = 0; i < count; ++i) put(ids + 2 * i, static_cast<std::uint16_t>(0x100 + i));
        for (int i = 0; i < count; ++i) comparison.answer(trigger, container, ids, count, static_cast<std::uint16_t>(0x100 + i));
        for (std::uint16_t id : {std::uint16_t{0}, std::uint16_t{0xff}, static_cast<std::uint16_t>(0x100 + count), std::uint16_t{0x8100},
                                 std::uint16_t{0x7fff}, invalid_flag})
            comparison.answer(trigger, container, ids, count, id);
    }
    for (std::int32_t count : {0, -1, -7, -8, -9, INT_MIN + 1, INT_MIN})
        for (const unsigned char* ids : {static_cast<const unsigned char*>(nullptr), static_cast<const unsigned char*>(memory.end())})
            comparison.answer(trigger, container, ids, count, 0x100);
}

void ids_past_the_count(Comparison& comparison) {
    Trigger trigger(comparison.fixture);
    Container container(comparison.fixture);
    std::vector<std::uint16_t> ids(96, 0x4242);
    for (int count = 0; count <= 40; ++count) {
        std::fill(ids.begin(), ids.end(), std::uint16_t{0x4242});
        std::fill(ids.begin(), ids.begin() + count, std::uint16_t{0x1111});
        comparison.answer(trigger, container, reinterpret_cast<unsigned char*>(ids.data()), count, 0x4242);
    }
}

void ids_split_across_neighbours(Comparison& comparison) {
    Trigger trigger(comparison.fixture);
    Container container(comparison.fixture);
    std::vector<std::uint16_t> ids(33, 0x3412);
    for (int count = 0; count <= 33; ++count)
        comparison.answer(trigger, container, reinterpret_cast<unsigned char*>(ids.data()), count, 0x1234);
}

void random_arrays(Comparison& comparison, std::mt19937_64& random) {
    Trigger trigger(comparison.fixture);
    Container container(comparison.fixture);
    GuardedIds memory(2);
    for (int round = 0; round < 400000; ++round) {
        const auto count = static_cast<std::int32_t>(random() % (round % 16 ? 48 : 3000));
        const std::size_t slack = random() % 34;
        unsigned char* ids = round & 1 ? memory.ending_at_guard(static_cast<std::size_t>(count)) - slack : memory.begin() + slack;
        const std::uint16_t spread = round % 3 ? 0xffff : 0x3f;
        for (std::int32_t i = 0; i < count; ++i) put(ids + 2 * i, static_cast<std::uint16_t>(random() & spread));
        std::uint16_t id = static_cast<std::uint16_t>(random() & spread);
        if (count && random() % 2) std::memcpy(&id, ids + 2 * (random() % static_cast<std::uint64_t>(count)), 2);
        if (random() % 32 == 0) id = invalid_flag;
        comparison.answer(trigger, container, ids, count, id);
    }
}

std::uint64_t dynamic_flags(const Fixture& fixture, smt::HasFlag engine, std::mt19937_64& random) {
    Trigger trigger(fixture);
    Container container(fixture);
    std::uint64_t cases = 0;
    for (int round = 0; round < 20000; ++round) {
        std::uint16_t ids[40];
        const auto count = static_cast<std::int32_t>(random() % 41);
        for (std::uint16_t& id : ids) id = static_cast<std::uint16_t>(random() % 64);
        if (round % 5 == 0 && count) ids[random() % static_cast<std::uint64_t>(count)] = invalid_flag;
        container.hold(ids, count);
        trigger.dynamic(round % 7 ? 1 + random() % 40 : 1ull << 63 >> random() % 63);
        const std::uint16_t id = round % 4 ? static_cast<std::uint16_t>(random() % 64) : invalid_flag;
        resolved_id = static_cast<std::uint32_t>(random() << 16) | id;
        const bool expected = engine(trigger.get(), container.scope());
        const unsigned resolved = resolver_calls, asked = container_requests;
        const bool given = smt::has_flag_entry(trigger.get(), container.scope());
        check(given == expected, "a dynamic flag answers as the engine's evaluator, resolved or not");
        check(expected == reference(reinterpret_cast<unsigned char*>(ids), count, id), "the engine looks for the resolved id");
        check(resolver_calls == resolved + 1 && container_requests == asked + 1, "a dynamic flag is resolved and looked up once");
        check(resolver_arguments[0] == container.scope() && resolver_arguments[2] == trigger.bytes() + string_object,
              "the engine resolves the name held at the string object");
        ++cases;
    }
    return cases;
}

void refused_routines(const Fixture& fixture, FakeImage& image) {
    smt::BuildAdapter build{};
    check(!smt::flag_simd_routine_matches(image.base(), build), "an empty layout is refused");
    build.flag_scan.has_flag = {fixture.rva, static_cast<std::uint32_t>(fixture.code.size()), fixture.sha256};
    check(smt::flag_simd_routine_matches(image.base(), build), "the engine's evaluator matches its reviewed bytes");
    for (std::size_t at : {std::size_t{0}, fixture.code.size() / 2, fixture.code.size() - 1}) {
        image.open();
        image.entry()[at] ^= 1;
        image.seal();
        check(!smt::flag_simd_routine_matches(image.base(), build), "a modified evaluator is refused");
        image.open();
        image.entry()[at] ^= 1;
        image.seal();
    }
    check(smt::flag_simd_routine_matches(image.base(), build), "the restored evaluator matches again");
}

void many_threads(const Fixture& fixture, smt::HasFlag engine) {
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < 4; ++t)
        threads.emplace_back([&, t] {
            std::mt19937_64 random(0x5eed00 + t);
            Trigger trigger(fixture);
            Container container(fixture);
            std::vector<std::uint16_t> ids(100);
            for (int round = 0; round < 50000; ++round) {
                for (int i = 0; i < 4; ++i) ids[random() % ids.size()] = static_cast<std::uint16_t>(random() % 200);
                container.hold(ids.data(), static_cast<std::int32_t>(random() % 101));
                trigger.fixed(static_cast<std::uint16_t>(random() % 200));
                check(smt::has_flag_entry(trigger.get(), container.scope()) == engine(trigger.get(), container.scope()),
                      "four threads at once answer as the engine");
            }
        });
    for (std::thread& thread : threads) thread.join();
}

double nanoseconds_per_call(smt::HasFlag function, std::vector<Trigger>& triggers, std::vector<Container>& containers) {
    using clock = std::chrono::steady_clock;
    constexpr int passes = 400;
    double best = 1e30;
    smt::HasFlag volatile called = function;
    volatile unsigned sink = 0;
    for (int trial = 0; trial < 15; ++trial) {
        unsigned hits = 0;
        const smt::HasFlag task = called;
        const auto begin = clock::now();
        for (int pass = 0; pass < passes; ++pass)
            for (std::size_t i = 0; i < triggers.size(); ++i) hits += task(triggers[i].get(), containers[i].scope());
        const std::chrono::duration<double, std::nano> elapsed = clock::now() - begin;
        sink = sink + hits;
        best = std::min(best, elapsed.count() / (passes * static_cast<double>(triggers.size())));
    }
    return best;
}

void timing(const Fixture& fixture, smt::HasFlag engine, smt::HasFlag hooked) {
    constexpr std::size_t objects = 256;
    std::mt19937_64 random(0x71e5);
    std::printf("INFO ns per evaluation, best of 15 trials: ids, engine, replacement behind a detour, ratio\n");
    const auto measure = [&](const std::string& label, auto count_of, bool present) {
        std::vector<Trigger> triggers;
        std::vector<Container> containers;
        std::vector<std::vector<std::uint16_t>> arrays;
        triggers.reserve(objects);
        containers.reserve(objects);
        for (std::size_t i = 0; i < objects; ++i) {
            const auto count = static_cast<std::size_t>(count_of());
            arrays.emplace_back(count + 1);
            for (std::size_t k = 0; k < count; ++k) arrays.back()[k] = static_cast<std::uint16_t>(random() | 1);
            const std::uint16_t wanted = present && count ? arrays.back()[random() % count] : std::uint16_t{0x4000};
            triggers.emplace_back(fixture, &quiet_get_flags);
            containers.emplace_back(fixture);
            triggers.back().fixed(wanted);
            containers.back().hold(arrays.back().data(), static_cast<std::int32_t>(count));
        }
        const double native = nanoseconds_per_call(engine, triggers, containers);
        const double replaced = nanoseconds_per_call(hooked, triggers, containers);
        std::printf("INFO %-22s %8.2f %8.2f %6.2fx\n", label.c_str(), native, replaced, native / replaced);
    };
    for (int count : {0, 1, 2, 4, 8, 12, 16, 24, 32, 64, 128, 256, 1024})
        measure("miss " + std::to_string(count), [count] { return count; }, false);
    measure("miss 0-7 mixed", [&] { return static_cast<int>(random() % 8); }, false);
    measure("miss 0-31 mixed", [&] { return static_cast<int>(random() % 32); }, false);
    measure("miss 0-127 mixed", [&] { return static_cast<int>(random() % 128); }, false);
    measure("hit 0-31 mixed", [&] { return static_cast<int>(random() % 32); }, true);
    measure("hit 0-127 mixed", [&] { return static_cast<int>(random() % 128); }, true);
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    check(fixture.externals.size() == 1 && fixture.externals[0].kind == 0, "the evaluator calls one engine routine");
    string_object = fixture.dynamic - 24;
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    const smt::FlagScanLayout layout{{fixture.rva, static_cast<std::uint32_t>(fixture.code.size()), fixture.sha256},
                                     fixture.dynamic, fixture.flag, fixture.get_flags, fixture.ids, fixture.count};
    if (build->features & smt::flag_simd) {
        const smt::FlagScanLayout& offered = build->flag_scan;
        check(offered.has_flag.rva == layout.has_flag.rva && offered.has_flag.size == layout.has_flag.size &&
                  !std::strcmp(offered.has_flag.sha256, fixture.sha256) && offered.trigger_dynamic == layout.trigger_dynamic &&
                  offered.trigger_flag == layout.trigger_flag && offered.trigger_get_flags == layout.trigger_get_flags &&
                  offered.flags_ids == layout.flags_ids && offered.flags_count == layout.flags_count,
              "the build's adapter holds the fixture's layout");
        std::puts("PASS: the build's adapter holds the fixture's layout");
    }

    FakeImage image(fixture, reinterpret_cast<const void*>(&resolve_dynamic));
    image.seal();
    refused_routines(fixture, image);
    std::puts("PASS: the evaluator is accepted with its reviewed bytes only");

    smt::configure_flag_scan(layout);
    smt::original_has_flag = image.evaluator();
    std::mt19937_64 random(0x534d54464c41);
    Comparison comparison{fixture, image.evaluator()};
    every_count_and_position(comparison);
    ids_past_the_count(comparison);
    ids_split_across_neighbours(comparison);
    std::printf("PASS: every count to 70 and every position, no and negative counts, up to an unreadable page (%llu cases)\n",
                static_cast<unsigned long long>(comparison.cases));
    const std::uint64_t structured = comparison.cases;
    random_arrays(comparison, random);
    std::printf("PASS: random ids, counts and byte alignments between two unreadable pages (%llu cases, %llu found in all)\n",
                static_cast<unsigned long long>(comparison.cases - structured), static_cast<unsigned long long>(comparison.found));
    const smt::FlagScanCounts fixed_only = smt::flag_scan_counts();
    check(fixed_only.answered == comparison.cases && fixed_only.dynamic == 0, "every fixed flag is counted as answered");

    const std::uint64_t dynamic_cases = dynamic_flags(fixture, image.evaluator(), random);
    check(smt::flag_scan_counts().dynamic == dynamic_cases, "every dynamic flag is counted as left to the engine");
    std::printf("PASS: dynamic flags, invalid ones included, run the engine's evaluator (%llu cases)\n",
                static_cast<unsigned long long>(dynamic_cases));

    {
        Trigger trigger(fixture);
        trigger.fixed(1);
        void* no_container = nullptr;
        smt::original_has_flag = &stand_in_original;
        check(smt::has_flag_entry(trigger.get(), &no_container) && null_container_calls == 1, "no container: left to the engine");
        smt::original_has_flag = image.evaluator();
        std::puts("PASS: a trigger without a container is left to the engine");
    }

    many_threads(fixture, image.evaluator());
    std::puts("PASS: four threads at once");

    FakeImage detoured(fixture, reinterpret_cast<const void*>(&resolve_dynamic));
    detoured.detour(reinterpret_cast<const void*>(&smt::has_flag_entry));
    detoured.seal();
    timing(fixture, image.evaluator(), detoured.evaluator());
    std::puts("PASS: flag_simd equals the engine's own evaluator; the game was not launched");
}
