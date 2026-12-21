#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "resource_scale.hpp"
#include "smt_api.hpp"
#include <algorithm>
#include <bit>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <sys/mman.h>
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
constexpr std::int64_t unity = 100000;

struct Global { std::uint64_t rva; std::int64_t value; };

struct Fixture {
    std::uint64_t host = 0, entry = 0, exit = 0;
    char sha256[65] = {};
    std::uint32_t frame = 0;
    Global zero{}, one{};
    std::vector<unsigned char> code;
};

template <typename T> T read_value(FILE* input) {
    T value{};
    check(std::fread(&value, sizeof value, 1, input) == 1, "fixture value");
    return value;
}

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private resource scale fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTRSCL1", 8), "fixture header");
    Fixture fixture;
    fixture.host = read_value<std::uint64_t>(input);
    const auto size = read_value<std::uint32_t>(input);
    check(std::fread(fixture.sha256, 1, 64, input) == 64, "host digest");
    fixture.entry = read_value<std::uint64_t>(input);
    fixture.exit = read_value<std::uint64_t>(input);
    fixture.frame = read_value<std::uint32_t>(input);
    fixture.zero = read_value<Global>(input);
    fixture.one = read_value<Global>(input);
    check(size > 0 && size < 0x4000 && fixture.host + size < image_span && fixture.zero.rva + 8 < image_span &&
              fixture.one.rva + 8 < image_span && fixture.host < fixture.entry && fixture.entry < fixture.exit &&
              fixture.exit < fixture.host + size && fixture.frame < 128 && fixture.frame % 8 == 0,
          "fixture bounds");
    fixture.code.resize(size);
    check(std::fread(fixture.code.data(), 1, size, input) == size && std::fgetc(input) == EOF, "host bytes");
    std::fclose(input);
    return fixture;
}

class EngineScaler {
public:
    explicit EngineScaler(const Fixture& fixture) {
        void* mapped = mmap(nullptr, image_span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        check(mapped != MAP_FAILED, "map the fake image");
        base_ = static_cast<unsigned char*>(mapped);
        std::memcpy(base_ + fixture.host, fixture.code.data(), fixture.code.size());
        std::memcpy(base_ + fixture.zero.rva, &fixture.zero.value, 8);
        std::memcpy(base_ + fixture.one.rva, &fixture.one.value, 8);
        unsigned char* thunk = base_ + fixture.host - page;
        unsigned char* at = thunk;
        const auto emit = [&at](std::initializer_list<unsigned char> bytes) { at = std::copy(bytes.begin(), bytes.end(), at); };
        const auto emit_address = [&at](const void* address) { std::memcpy(at, &address, 8); at += 8; };
        emit({0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53});
        emit({0x48, 0x83, 0xec, static_cast<unsigned char>(fixture.frame)});
        emit({0x48, 0x89, 0x3c, 0x24, 0x49, 0x89, 0xf5, 0x49, 0xbf});
        emit_address(base_ + fixture.zero.rva);
        emit({0x48, 0xb8});
        emit_address(base_ + fixture.entry);
        emit({0xff, 0xe0});
        check(mprotect(base_, image_span, PROT_READ | PROT_EXEC) == 0, "protect the fake image");
        scale_ = reinterpret_cast<smt::ResourceScale>(thunk);
        check(smt::expected_code(base_ + fixture.host, fixture.code.size(), fixture.sha256), "the host has its reviewed bytes");
    }
    ~EngineScaler() { munmap(base_, image_span); }
    EngineScaler(const EngineScaler&) = delete;
    EngineScaler& operator=(const EngineScaler&) = delete;
    smt::ResourceScale scale() const { return scale_; }

private:
    unsigned char* base_ = nullptr;
    smt::ResourceScale scale_ = nullptr;
};

struct Descriptor {
    void* data;
    std::uint32_t capacity;
    std::int32_t count;
};
static_assert(sizeof(Descriptor) == 16 && offsetof(Descriptor, count) == 12);

class GuardedPage {
public:
    GuardedPage() {
        void* mapped = mmap(nullptr, 3 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check(mapped != MAP_FAILED, "map a guarded page");
        begin_ = static_cast<unsigned char*>(mapped) + page;
        allow(PROT_READ | PROT_WRITE);
    }
    ~GuardedPage() { munmap(begin_ - page, 3 * page); }
    GuardedPage(const GuardedPage&) = delete;
    GuardedPage& operator=(const GuardedPage&) = delete;
    void allow(int protection) { check(mprotect(begin_, page, protection) == 0, "protect a guarded page"); }
    unsigned char* begin() const { return begin_; }
    unsigned char* end() const { return begin_ + page; }

private:
    unsigned char* begin_ = nullptr;
};

constexpr std::int64_t edges[] = {INT64_MIN, INT64_MIN + 1, -6074000999, -3037000500, -3037000499, -100001, -100000, -99999, -2, -1, 0,
                                  1, 2, 49999, 50000, 99999, 100000, 100001, 200000, 3037000498, 3037000499, 3037000500,
                                  6074000999, INT64_MAX - 1, INT64_MAX};

std::int64_t random_operand(std::mt19937_64& random) {
    switch (random() % 6) {
    case 0: return std::bit_cast<std::int64_t>(random());
    case 1: return edges[random() % std::size(edges)];
    case 2: return static_cast<std::int64_t>(random() % 6200000001) - 3100000000;
    case 3: return static_cast<std::int64_t>(random() % 400001) - 100000;
    case 4: return std::bit_cast<std::int64_t>(random()) >> random() % 64;
    default: return random() % 2 ? 0 : unity;
    }
}

class Comparison {
public:
    explicit Comparison(smt::ResourceScale engine) : engine_(engine) {}

    std::int64_t one(std::int64_t value, std::int64_t factor) {
        std::int64_t native = value, replaced = value, multiplier = factor;
        run(engine_, &native, &multiplier, 1);
        run(&smt::scale_resources, &replaced, &multiplier, 1);
        check(native == replaced && multiplier == factor, "a single product differs from the engine's");
        ++products;
        return native;
    }

    void arena(const std::vector<unsigned char>& initial, std::size_t values_at, std::size_t factors_at, std::int32_t count) {
        std::vector<unsigned char> native = initial, replaced = initial;
        run(engine_, native.data() + values_at, native.data() + factors_at, count);
        run(&smt::scale_resources, replaced.data() + values_at, replaced.data() + factors_at, count);
        check(native == replaced, "an array, or memory around it, differs from the engine's");
        ++arrays;
    }

    static void run(smt::ResourceScale scale, void* values, void* factors, std::int32_t count) {
        Descriptor destination{values, 0x5a5a5a5a, count}, multipliers{factors, 0x5a5a5a5a, -17};
        const Descriptor destination_before = destination, multipliers_before = multipliers;
        Descriptor *destination_view = &destination, *multipliers_view = &multipliers;
        scale(&destination_view, &multipliers_view);
        check(!std::memcmp(&destination, &destination_before, 16) && !std::memcmp(&multipliers, &multipliers_before, 16) &&
                  destination_view == &destination && multipliers_view == &multipliers,
              "a descriptor changed");
    }

    std::uint64_t products = 0, arrays = 0;

private:
    smt::ResourceScale engine_;
};

void random_arrays(Comparison& comparison, std::mt19937_64& random) {
    constexpr std::size_t bytes = 1600;
    std::vector<unsigned char> memory(bytes);
    for (int round = 0; round < 60000; ++round) {
        for (std::size_t at = 0; at + 8 <= bytes; at += 8) {
            const std::int64_t value = random_operand(random);
            std::memcpy(memory.data() + at, &value, 8);
        }
        const auto count = static_cast<std::int32_t>(random() % (round % 8 ? 18 : 90));
        const std::size_t room = bytes - 8 * static_cast<std::size_t>(count);
        const bool overlapping = round % 3 == 0;
        const std::size_t values_at = random() % (overlapping ? 40 : 64);
        const std::size_t factors_at = overlapping ? random() % 80 : room - random() % 64;
        comparison.arena(memory, values_at, factors_at, count);
    }
}

void descriptor_overwritten(smt::ResourceScale engine) {
    struct Block { Descriptor descriptor; std::int64_t tail[6]; };
    const auto run = [](smt::ResourceScale scale, std::int64_t factor) {
        Block block{{nullptr, 0, 3}, {7 * unity, 9 * unity, 11 * unity, 1, 2, 3}};
        block.descriptor.data = reinterpret_cast<unsigned char*>(&block) + 8;
        std::int64_t factors[] = {factor, factor, factor, factor, factor, factor, factor, factor};
        Descriptor multipliers{factors, 0, 8};
        Descriptor *destination_view = &block.descriptor, *multipliers_view = &multipliers;
        scale(&destination_view, &multipliers_view);
        block.descriptor.data = nullptr;
        return block;
    };
    for (std::int64_t factor : {std::int64_t{0}, std::int64_t{50000}, std::int64_t{200000}, std::int64_t{-1}}) {
        const Block native = run(engine, factor), replaced = run(&smt::scale_resources, factor);
        check(!std::memcmp(&native, &replaced, sizeof native), "an output over its own count differs from the engine's");
    }
}

void untouched_memory(smt::ResourceScale scale) {
    GuardedPage values, factors;
    for (std::int32_t count : {INT_MIN, -1, 0}) Comparison::run(scale, values.end(), factors.end(), count);
    for (int count = 1; count <= 33; ++count) {
        auto* held = reinterpret_cast<std::int64_t*>(values.end()) - count;
        auto* multipliers = reinterpret_cast<std::int64_t*>(factors.end()) - count;
        std::fill_n(held, count, std::int64_t{300000});
        std::fill_n(multipliers, count, std::int64_t{50000});
        Comparison::run(scale, held, multipliers, count);
        check(std::all_of(held, held + count, [](std::int64_t v) { return v == 150000; }), "arrays ending at unreadable pages");
    }
    std::fill_n(reinterpret_cast<std::int64_t*>(values.begin()), 8, std::int64_t{0});
    values.allow(PROT_READ);
    Comparison::run(scale, values.begin(), factors.end(), 8);
    values.allow(PROT_READ | PROT_WRITE);
    std::fill_n(reinterpret_cast<std::int64_t*>(values.begin()), 8, std::int64_t{-100001});
    std::fill_n(reinterpret_cast<std::int64_t*>(factors.begin()), 8, unity);
    values.allow(PROT_READ);
    factors.allow(PROT_READ);
    Comparison::run(scale, values.begin(), factors.begin(), 8);
}

void timing(smt::ResourceScale engine) {
    using clock = std::chrono::steady_clock;
    constexpr std::size_t calls = 512;
    constexpr const char* names[] = {"zero values", "unity factors", "ordinary", "wide", "mixed"};
    std::mt19937_64 random(0x71e5);
    std::printf("INFO ns per call, best of 25 trials: elements, pattern, engine loop, replacement, ratio\n");
    for (std::size_t count : {1, 8, 32, 64, 256}) {
        for (std::size_t pattern = 0; pattern < std::size(names); ++pattern) {
            std::vector<std::int64_t> initial(calls * count), values(calls * count), factors(calls * count);
            for (std::size_t i = 0; i < initial.size(); ++i) {
                initial[i] = pattern == 0   ? 0
                             : pattern == 3 ? std::bit_cast<std::int64_t>(random())
                             : pattern == 4 ? random_operand(random)
                                            : static_cast<std::int64_t>(random() % 2000000001) - 1000000000;
                factors[i] = pattern == 1   ? unity
                             : pattern == 3 ? std::bit_cast<std::int64_t>(random() >> 1)
                             : pattern == 4 ? random_operand(random)
                                            : 1 + static_cast<std::int64_t>(random() % 200000);
            }
            std::vector<Descriptor> held(calls), multipliers(calls);
            std::vector<Descriptor*> held_view(calls), multipliers_view(calls);
            for (std::size_t i = 0; i < calls; ++i) {
                held[i] = {values.data() + i * count, 0, static_cast<std::int32_t>(count)};
                multipliers[i] = {factors.data() + i * count, 0, static_cast<std::int32_t>(count)};
                held_view[i] = &held[i];
                multipliers_view[i] = &multipliers[i];
            }
            double best[2] = {1e30, 1e30};
            smt::ResourceScale volatile methods[2] = {engine, &smt::scale_resources};
            for (int trial = 0; trial < 50; ++trial) {
                values = initial;
                for (std::size_t i = 0; i < calls; ++i) held[i].data = values.data() + i * count;
                const smt::ResourceScale scale = methods[trial % 2];
                const auto begin = clock::now();
                for (std::size_t i = 0; i < calls; ++i) scale(&held_view[i], &multipliers_view[i]);
                const std::chrono::duration<double, std::nano> elapsed = clock::now() - begin;
                best[trial % 2] = std::min(best[trial % 2], elapsed.count() / calls);
            }
            std::printf("INFO %4zu %-14s %9.2f %9.2f %6.2fx\n", count, names[pattern], best[0], best[1], best[0] / best[1]);
        }
    }
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    check(fixture.zero.value == 0 && fixture.one.value == unity, "the engine's zero and one");
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    check(!(build->features & smt::resource_scale) && build->resource_scale.size == 0,
          "the build offers no routine to replace: every copy is inlined");
    std::puts("PASS: the build does not offer resource_scale");

    const EngineScaler engine(fixture);
    std::mt19937_64 random(0x534d54525343);
    Comparison comparison(engine.scale());
    for (std::int64_t value : edges)
        for (std::int64_t factor : edges) comparison.one(value, factor);
    for (int i = 0; i < 1000000; ++i) comparison.one(random_operand(random), random_operand(random));
    const auto widened = static_cast<std::int64_t>(static_cast<std::uint64_t>((static_cast<unsigned __int128>(INT64_MAX) * INT64_MAX) / 100000));
    check(comparison.one(INT64_MAX, INT64_MAX) != widened, "a widened product is not the engine's overflow behaviour");
    std::printf("PASS: products at the bounds and at random equal the engine's (%llu)\n", static_cast<unsigned long long>(comparison.products));

    random_arrays(comparison, random);
    descriptor_overwritten(engine.scale());
    std::printf("PASS: arrays of 0 to 89 elements, unaligned and overlapping, equal the engine's (%llu)\n",
                static_cast<unsigned long long>(comparison.arrays));

    untouched_memory(engine.scale());
    untouched_memory(&smt::scale_resources);
    std::puts("PASS: the engine and the replacement skip the same reads and writes and stay inside the arrays");

    timing(engine.scale());
    std::puts("PASS: scale_resources equals the engine's inlined loop; the game was not launched");
}
