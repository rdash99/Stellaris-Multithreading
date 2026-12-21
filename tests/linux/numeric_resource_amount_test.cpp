#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "numeric_fixes.cpp"
#include "smt_api.hpp"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <sys/mman.h>
#include <vector>

namespace {
void check(bool ok, const char* message) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}

void pass(const char* message) { std::printf("PASS: %s\n", message); }

template <typename T> T read_value(FILE* input, const char* what) {
    T value{};
    check(std::fread(&value, sizeof value, 1, input) == 1, what);
    return value;
}

enum ExternalKind : std::uint32_t { external_call, external_jump, external_rip };
struct External { std::uint32_t kind, offset; std::uint64_t target; };
struct EngineRoutine {
    std::uint64_t rva = 0;
    std::string sha256;
    std::vector<unsigned char> code;
    std::vector<External> externals;
};
struct EngineFacts {
    std::uint64_t resource_count, memset, array_class, resource_at, has_maximum, maximum, set_entry,
        subtract_from_situation, hand_over, load_slot, store_slot, situation_test_slot, country_offset, situation_offset,
        resource_index;
};
struct ReviewedPatch {
    std::uint64_t site = 0;
    std::uint32_t length = 0;
    std::uint8_t original[16]{}, patched[16]{};
};
struct Fixture {
    EngineRoutine add_resource, add_entry;
    EngineFacts facts{};
    ReviewedPatch situation, stockpile;
};

EngineRoutine read_routine(FILE* input) {
    EngineRoutine routine;
    routine.rva = read_value<std::uint64_t>(input, "routine rva");
    const auto size = read_value<std::uint32_t>(input, "routine size");
    check(size > 0 && size < 0x1000, "routine size is plausible");
    char digest[64];
    check(std::fread(digest, 1, sizeof digest, input) == sizeof digest, "routine digest");
    routine.sha256.assign(digest, sizeof digest);
    routine.code.resize(size);
    check(std::fread(routine.code.data(), 1, size, input) == size, "routine bytes");
    const auto count = read_value<std::uint32_t>(input, "external count");
    for (std::uint32_t i = 0; i < count; ++i) {
        External external{};
        external.kind = read_value<std::uint32_t>(input, "external kind");
        external.offset = read_value<std::uint32_t>(input, "external offset");
        external.target = read_value<std::uint64_t>(input, "external target");
        routine.externals.push_back(external);
    }
    return routine;
}

ReviewedPatch read_patch(FILE* input) {
    ReviewedPatch patch;
    patch.site = read_value<std::uint64_t>(input, "patch site");
    patch.length = read_value<std::uint32_t>(input, "patch length");
    check(patch.length > 0 && patch.length <= sizeof patch.original, "patch length is plausible");
    check(std::fread(patch.original, 1, 16, input) == 16 && std::fread(patch.patched, 1, 16, input) == 16, "patch bytes");
    return patch;
}

Fixture read_fixture(const char* path) {
    FILE* input = std::fopen(path, "rb");
    check(input, "open the private AddResource fixture");
    char magic[8];
    check(std::fread(magic, 1, 8, input) == 8 && !std::memcmp(magic, "SMTNRA01", 8), "fixture header");
    check(read_value<std::uint32_t>(input, "routine count") == 2, "two routines");
    Fixture fixture;
    fixture.add_resource = read_routine(input);
    fixture.add_entry = read_routine(input);
    fixture.facts = read_value<EngineFacts>(input, "engine facts");
    check(read_value<std::uint32_t>(input, "patch count") == 2, "two patches");
    fixture.situation = read_patch(input);
    fixture.stockpile = read_patch(input);
    check(std::fgetc(input) == EOF, "no trailing fixture data");
    std::fclose(input);
    return fixture;
}

constexpr std::uint64_t text_begin = 0x800000, text_end = 0x3829661, image_span = 0x5610000;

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

    void place(std::uint64_t rva, const void* bytes, std::size_t size) {
        check(rva >= text_begin && rva + size <= text_end, "placement inside the text");
        for (const auto& [start, length] : placed_)
            check(rva + size <= start || start + length <= rva, "placements do not overlap");
        placed_.push_back({rva, size});
        std::memcpy(base_ + rva, bytes, size);
    }

    template <typename Function> void stand_in(std::uint64_t rva, Function* function) {
        const void* target = reinterpret_cast<const void*>(function);
        unsigned char code[12] = {0x48, 0xb8};
        std::memcpy(code + 2, &target, 8);
        code[10] = 0xff;
        code[11] = 0xe0;
        place(rva, code, sizeof code);
    }

    void executable(bool on) const {
        check(mprotect(base_ + text_begin, text_end - text_begin, on ? PROT_READ | PROT_EXEC : PROT_READ | PROT_WRITE) == 0,
              "protect the fake text");
    }

    void write_code(std::uint64_t rva, const std::uint8_t* bytes, std::size_t size) const {
        executable(false);
        std::memcpy(base_ + rva, bytes, size);
        executable(true);
    }

private:
    unsigned char* base_ = nullptr;
    std::vector<std::pair<std::uint64_t, std::size_t>> placed_;
};

constexpr std::int32_t resource_kinds = 12, added_resource = 5;
constexpr std::int64_t starting_stock = 7, units_per_whole = 100000;
struct Resource { unsigned char bytes[16]; };
struct ResourceArray { std::int64_t* values; std::int32_t capacity, count; };
struct Handover { int calls; std::int64_t amount; const void* country; const void* resource; const void* reason; };

Resource resources[resource_kinds];
std::int64_t stored_stock[resource_kinds];
std::int64_t situation_change = 0;
Handover handover{};
bool situation_open = false;
int stores = 0, misuse = 0;
unsigned char country[64];
unsigned char reason[64];
void* situation_object[1];
void* situation_class[8];
void* module_class[64];
void* module_object[8];

std::int32_t stand_in_resource_count() { return resource_kinds; }
void* stand_in_memset(void* to, int value, std::size_t size) { return std::memset(to, value, size); }
Resource* stand_in_resource_at(ResourceArray** array, std::int32_t index) {
    if ((*array)->count != resource_kinds) ++misuse;
    return &resources[index];
}
bool stand_in_has_maximum(const Resource*, const void* owner) {
    if (owner != country) ++misuse;
    return false;
}
std::int64_t stand_in_maximum(const Resource*, const void*) { ++misuse; return 0; }
void stand_in_set_entry(ResourceArray**, const Resource*, const std::int64_t*) {}
void stand_in_subtract(void* situation, ResourceArray**, const Resource* resource, std::int64_t amount) {
    if (situation != situation_object || resource != &resources[added_resource]) ++misuse;
    situation_change = amount;
}
void stand_in_hand_over(void* situation, const void* owner, const void* resource, std::int64_t amount, const void* why) {
    if (situation != situation_object) ++misuse;
    handover = {handover.calls + 1, amount, owner, resource, why};
}
void module_load(void* module, ResourceArray** array, int) {
    if (module != module_object) ++misuse;
    for (std::int32_t i = 0; i < resource_kinds; ++i) {
        if ((*array)->values[i] != 0) ++misuse;
        (*array)->values[i] = starting_stock;
    }
}
void module_store(void* module, ResourceArray** array, int) {
    if (module != module_object) ++misuse;
    std::copy_n((*array)->values, resource_kinds, stored_stock);
    ++stores;
}
bool situation_test(void*) { return situation_open; }

template <typename Function> void* slot(Function* function) { return reinterpret_cast<void*>(function); }

std::int64_t whole_units(std::int64_t amount) { return amount / units_per_whole; }
std::int64_t narrowed(std::int64_t amount) {
    return static_cast<std::int64_t>(static_cast<std::int32_t>(whole_units(amount))) * units_per_whole;
}
std::int64_t exact(std::int64_t amount) { return whole_units(amount) * units_per_whole; }

using AddResource = void (*)(void* module, const Resource* resource, std::int64_t amount, const void* reason);
struct Results { std::int64_t handed_over, added; };

Results run_both_branches(AddResource add_resource, std::int64_t amount) {
    Results results{};
    handover = {};
    situation_open = true;
    add_resource(module_object, &resources[added_resource], amount, reason);
    check(handover.calls == 1 && handover.country == country && handover.resource == &resources[added_resource] &&
          handover.reason == reason && situation_change == amount,
          "the situation branch hands over the country, the resource and the reason it was given");
    for (std::int64_t value : stored_stock) check(value == starting_stock, "the situation branch leaves the stockpile alone");
    results.handed_over = handover.amount;
    situation_open = false;
    add_resource(module_object, &resources[added_resource], amount, reason);
    check(handover.calls == 1, "the stockpile branch hands nothing over");
    for (std::int32_t i = 0; i < resource_kinds; ++i)
        check(i == added_resource || stored_stock[i] == starting_stock, "the stockpile branch changes one entry");
    results.added = static_cast<std::int64_t>(static_cast<std::uint64_t>(stored_stock[added_resource]) - starting_stock);
    check(misuse == 0, "every engine callee gets its SysV arguments");
    return results;
}

std::vector<std::int64_t> test_amounts() {
    using Limits = std::numeric_limits<std::int64_t>;
    std::vector<std::int64_t> amounts = {0, 1, -1, 99999, -99999, 100000, -100000, 199999, -199999, Limits::max(),
                                         Limits::min(), Limits::min() + 1};
    for (std::int64_t units : {2147483647LL, 2147483648LL, 4294967295LL, 4294967296LL, 6442450944LL})
        for (std::int64_t offset : {-100001LL, -100000LL, -1LL, 0LL, 1LL, 99999LL, 100000LL}) {
            amounts.push_back(units * units_per_whole + offset);
            amounts.push_back(-units * units_per_whole + offset);
        }
    std::mt19937_64 random(42);
    for (int i = 0; i < 20000; ++i) {
        const auto value = static_cast<std::int64_t>(random() >> (1 + random() % 62));
        amounts.push_back(random() & 1 ? value : -value);
    }
    return amounts;
}

template <typename Layout>
bool production_functions_accept(const Fixture& fixture, unsigned char* base, FakeImage& image) {
    Layout layout{};
    if constexpr (sizeof layout.original[0] >= 9) {
        const std::uint64_t feature = smt::bit(smt::Feature2::numeric_resource_amount);
        layout.add_resource.rva = fixture.add_resource.rva;
        layout.add_resource.size = fixture.add_resource.code.size();
        layout.add_resource.sha256 = fixture.add_resource.sha256.c_str();
        const ReviewedPatch* reviewed[2] = {&fixture.situation, &fixture.stockpile};
        for (int i = 0; i < 2; ++i) {
            layout.sites[i] = reviewed[i]->site;
            layout.lengths[i] = reviewed[i]->length;
            std::memcpy(layout.original[i], reviewed[i]->original, reviewed[i]->length);
            std::memcpy(layout.patched[i], reviewed[i]->patched, reviewed[i]->length);
        }
        check(smt::numeric_fixes_match(base, layout, feature), "numeric_fixes_match accepts the reviewed routine and sites");
        check(smt::numeric_fixes_match(base, layout, 0), "numeric_fixes_match checks nothing for an unrequested feature");
        Layout wrong = layout;
        wrong.original[1][8] ^= 1;
        check(!smt::numeric_fixes_match(base, wrong, feature), "numeric_fixes_match refuses other bytes at a site");
        wrong = layout;
        wrong.sites[0] = layout.add_resource.rva + layout.add_resource.size;
        check(!smt::numeric_fixes_match(base, wrong, feature), "numeric_fixes_match refuses a site outside the routine");
        std::uint8_t changed = static_cast<std::uint8_t>(base[fixture.add_resource.rva + 0x20] ^ 1);
        image.write_code(fixture.add_resource.rva + 0x20, &changed, 1);
        check(!smt::numeric_fixes_match(base, layout, feature), "numeric_fixes_match refuses a changed routine");
        changed ^= 1;
        image.write_code(fixture.add_resource.rva + 0x20, &changed, 1);
        smt::LivePatch live[2];
        check(smt::numeric_fix_patches(base, layout, 0, live) == 0 && smt::numeric_fix_patches(base, layout, feature, live) == 2,
              "numeric_fix_patches hands out both patches only when requested");
        for (int i = 0; i < 2; ++i)
            check(live[i].at == base + reviewed[i]->site && live[i].length == reviewed[i]->length &&
                  !std::memcmp(live[i].original, reviewed[i]->original, live[i].length) &&
                  !std::memcmp(live[i].patched, reviewed[i]->patched, live[i].length),
                  "numeric_fix_patches gives the reviewed bytes at the live addresses");
        return true;
    } else {
        return false;
    }
}
}

int main(int argc, char** argv) {
    if (argc != 3) return 2;
    const Fixture fixture = read_fixture(argv[2]);
    const smt::BuildAdapter* build = smt::find_build_id(argv[1]);
    check(build, "the named build is a supported Linux build");
    if (build->features2 & smt::bit(smt::Feature2::numeric_resource_amount)) {
        const smt::NumericFixesLayout& adapter = build->numeric_fixes;
        check(adapter.add_resource.rva == fixture.add_resource.rva &&
              adapter.add_resource.size == fixture.add_resource.code.size() &&
              fixture.add_resource.sha256 == adapter.add_resource.sha256, "the adapter names the fixture's AddResource");
        const ReviewedPatch* reviewed[2] = {&fixture.situation, &fixture.stockpile};
        for (int i = 0; i < 2; ++i)
            check(adapter.sites[i] == reviewed[i]->site && adapter.lengths[i] == reviewed[i]->length &&
                  !std::memcmp(adapter.original[i], reviewed[i]->original, adapter.lengths[i]) &&
                  !std::memcmp(adapter.patched[i], reviewed[i]->patched, adapter.lengths[i]),
                  "the adapter holds the fixture's patches");
        pass("the build's adapter holds the fixture's layout");
    } else {
        std::printf("NOTE: the build's adapter does not offer numeric_resource_amount yet\n");
    }

    FakeImage image;
    const EngineFacts& facts = fixture.facts;
    image.place(fixture.add_resource.rva, fixture.add_resource.code.data(), fixture.add_resource.code.size());
    image.place(fixture.add_entry.rva, fixture.add_entry.code.data(), fixture.add_entry.code.size());
    image.stand_in(facts.resource_count, &stand_in_resource_count);
    image.stand_in(facts.memset, &stand_in_memset);
    image.stand_in(facts.resource_at, &stand_in_resource_at);
    image.stand_in(facts.has_maximum, &stand_in_has_maximum);
    image.stand_in(facts.maximum, &stand_in_maximum);
    image.stand_in(facts.set_entry, &stand_in_set_entry);
    image.stand_in(facts.subtract_from_situation, &stand_in_subtract);
    image.stand_in(facts.hand_over, &stand_in_hand_over);
    const std::uint64_t provided[] = {facts.resource_count, facts.memset, facts.resource_at, facts.has_maximum, facts.maximum,
                                      facts.set_entry, facts.subtract_from_situation, facts.hand_over, fixture.add_entry.rva};
    for (const External& external : fixture.add_resource.externals)
        check(external.kind == external_rip ? external.target == facts.array_class
                                            : std::count(std::begin(provided), std::end(provided), external.target) == 1,
              "every external of AddResource is provided");

    for (std::int32_t i = 0; i < resource_kinds; ++i) std::memcpy(resources[i].bytes + facts.resource_index, &i, sizeof i);
    module_class[facts.load_slot / 8] = slot(&module_load);
    module_class[facts.store_slot / 8] = slot(&module_store);
    situation_class[facts.situation_test_slot / 8] = slot(&situation_test);
    situation_object[0] = situation_class;
    module_object[0] = module_class;
    module_object[facts.country_offset / 8] = country;
    module_object[facts.situation_offset / 8] = situation_object;
    image.executable(true);

    unsigned char* base = image.at(0);
    check(smt::expected_code(base + fixture.add_resource.rva, fixture.add_resource.code.size(), fixture.add_resource.sha256.c_str()),
          "AddResource at its RVA holds its reviewed bytes");
    pass("AddResource at its RVA holds its reviewed bytes");
    if (production_functions_accept<smt::NumericFixesLayout>(fixture, base, image))
        pass("numeric_fixes_match and numeric_fix_patches handle the Linux sites");
    else
        std::printf("NOTE: NumericFixesLayout holds %zu bytes a site, the Linux patch needs %u: "
                    "numeric_fixes_match was not exercised\n",
                    sizeof smt::NumericFixesLayout{}.original[0], fixture.situation.length);

    const auto add_resource = reinterpret_cast<AddResource>(base + fixture.add_resource.rva);
    const std::vector<std::int64_t> amounts = test_amounts();
    const auto beyond_int32 = std::count_if(amounts.begin(), amounts.end(),
                                            [](std::int64_t amount) { return narrowed(amount) != exact(amount); });
    check(beyond_int32 > 1000 && static_cast<std::size_t>(beyond_int32) + 1000 < amounts.size(),
          "the amounts lie on both sides of the int32 range");
    const auto every_result_is = [&](std::int64_t (*expected)(std::int64_t)) {
        return std::all_of(amounts.begin(), amounts.end(), [&](std::int64_t amount) {
            const Results results = run_both_branches(add_resource, amount);
            return results.handed_over == expected(amount) && results.added == expected(amount);
        });
    };
    const auto write_patch = [&](const ReviewedPatch& patch, const std::uint8_t* bytes) {
        image.write_code(patch.site, bytes, patch.length);
    };

    check(every_result_is(&narrowed), "original: the engine wraps the whole units to int32 on both branches");
    pass("original: the engine wraps the whole units to int32 on both branches");
    for (const ReviewedPatch* patch : {&fixture.situation, &fixture.stockpile}) {
        check(!std::memcmp(base + patch->site, patch->original, patch->length), "the site holds its original bytes");
        write_patch(*patch, patch->patched);
    }
    check(every_result_is(&exact), "patched: both branches keep all 64 bits");
    pass("patched: both branches keep all 64 bits, and in-range amounts are unchanged");

    int caught = 0, tried = 0;
    for (const ReviewedPatch* patch : {&fixture.situation, &fixture.stockpile}) {
        std::vector<std::vector<std::uint8_t>> wrong_images = {
            {patch->original, patch->original + patch->length},
            {0x48, 0xc1, 0xea, 0x0e, 0x48, 0x01, 0xd0, 0x66, 0x90},
            {0x48, 0xc1, 0xfa, 0x0e, 0x01, 0xc2, 0x48, 0x63, 0xc2},
            {0x48, 0xc1, 0xfa, 0x0e, 0x48, 0x89, 0xd0, 0x66, 0x90}};
        for (const std::vector<std::uint8_t>& wrong : wrong_images) {
            check(wrong.size() == patch->length, "a wrong image is as long as the patch");
            write_patch(*patch, wrong.data());
            ++tried;
            caught += !every_result_is(&exact);
            write_patch(*patch, patch->patched);
        }
    }
    check(caught == tried, "every wrong patch is caught");
    check(every_result_is(&exact), "the right patch passes again");
    for (const ReviewedPatch* patch : {&fixture.situation, &fixture.stockpile}) write_patch(*patch, patch->original);
    check(every_result_is(&narrowed), "restored: the engine's narrowing again");
    check(smt::expected_code(base + fixture.add_resource.rva, fixture.add_resource.code.size(), fixture.add_resource.sha256.c_str()),
          "restored: the reviewed bytes again");
    pass("restored: the reviewed bytes and the engine's narrowing again");
    check(stores > 0, "AddResource stored the stockpile");
    std::printf("PASS: %zu amounts through the engine's whole AddResource, %td beyond int32 whole units; %d of %d wrong "
                "patches caught\n", amounts.size(), beyond_int32, caught, tried);
    return 0;
}
