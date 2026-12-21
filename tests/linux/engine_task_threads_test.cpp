#include "build_adapter.hpp"
#include "dll_files.hpp"
#include "engine_task_threads.hpp"
#include "feature_activity.hpp"
#include <sys/mman.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <utility>
#include <variant>
#include <vector>

static void check(bool ok, const char* why) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s\n", why); std::fflush(stderr); std::_Exit(1); }
}
template <class T> static void put(unsigned char* p, T v) { std::memcpy(p, &v, sizeof v); }
template <class T> static T get(const unsigned char* p) { T v; std::memcpy(&v, p, sizeof v); return v; }

namespace {
std::vector<std::string> log_lines;
}

namespace smt {
void append_dll_log(const char* line) noexcept { log_lines.emplace_back(line); }
}

namespace {
struct Json;
using JsonMembers = std::vector<std::pair<std::string, Json>>;
using JsonItems = std::vector<Json>;
struct Json {
    std::variant<std::nullptr_t, bool, double, std::string, JsonItems, JsonMembers> value;

    const Json& operator[](const char* key) const {
        const auto* members = std::get_if<JsonMembers>(&value);
        check(members != nullptr, "json: an object was expected");
        for (const auto& [name, member] : *members)
            if (name == key) return member;
        std::fprintf(stderr, "FAIL: json: no key %s\n", key);
        std::_Exit(1);
    }
    const std::string& text() const {
        const auto* string = std::get_if<std::string>(&value);
        check(string != nullptr, "json: a string was expected");
        return *string;
    }
    std::uint64_t hex() const { return std::strtoull(text().c_str(), nullptr, 16); }
    std::uint64_t integer() const {
        const auto* number = std::get_if<double>(&value);
        check(number != nullptr && *number >= 0, "json: a non-negative number was expected");
        return static_cast<std::uint64_t>(*number);
    }
};

class JsonReader {
public:
    explicit JsonReader(std::string text) : text_(std::move(text)) {}
    Json document() {
        Json parsed = value();
        skip_space();
        check(at_ == text_.size(), "json: text after the document");
        return parsed;
    }

private:
    std::string text_;
    std::size_t at_ = 0;

    void skip_space() { while (at_ < text_.size() && std::isspace(static_cast<unsigned char>(text_[at_]))) ++at_; }
    char next_significant() {
        skip_space();
        check(at_ < text_.size(), "json: unexpected end");
        return text_[at_];
    }
    void expect(char wanted) {
        check(next_significant() == wanted, "json: unexpected character");
        ++at_;
    }
    bool literal(const char* word) {
        const std::size_t length = std::strlen(word);
        if (text_.compare(at_, length, word) != 0) return false;
        at_ += length;
        return true;
    }
    Json value() {
        const char first = next_significant();
        if (first == '{') return Json{object()};
        if (first == '[') return Json{array()};
        if (first == '"') return Json{string()};
        if (literal("true")) return Json{true};
        if (literal("false")) return Json{false};
        if (literal("null")) return Json{nullptr};
        return Json{number()};
    }
    JsonMembers object() {
        JsonMembers members;
        expect('{');
        if (next_significant() == '}') { ++at_; return members; }
        while (true) {
            std::string name = string();
            expect(':');
            members.emplace_back(std::move(name), value());
            if (next_significant() == '}') { ++at_; return members; }
            expect(',');
        }
    }
    JsonItems array() {
        JsonItems items;
        expect('[');
        if (next_significant() == ']') { ++at_; return items; }
        while (true) {
            items.push_back(value());
            if (next_significant() == ']') { ++at_; return items; }
            expect(',');
        }
    }
    std::string string() {
        expect('"');
        std::string out;
        while (true) {
            check(at_ < text_.size(), "json: unterminated string");
            const char c = text_[at_++];
            if (c == '"') return out;
            if (c != '\\') { out += c; continue; }
            check(at_ < text_.size(), "json: unterminated escape");
            const char escaped = text_[at_++];
            if (escaped == 'n') out += '\n';
            else if (escaped == 't') out += '\t';
            else if (escaped == 'u') { check(at_ + 4 <= text_.size(), "json: short unicode escape"); at_ += 4; out += '?'; }
            else out += escaped;
        }
    }
    double number() {
        const char* start = text_.c_str() + at_;
        char* end = nullptr;
        const double parsed = std::strtod(start, &end);
        check(end != start, "json: a value was expected");
        at_ += static_cast<std::size_t>(end - start);
        return parsed;
    }
};

std::vector<unsigned char> read_file(const char* path) {
    std::ifstream file(path, std::ios::binary);
    check(file.good(), "open an input file");
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}

class Sha256 {
public:
    static std::string hex(const unsigned char* data, std::size_t size) {
        std::array<std::uint32_t, 8> state = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::vector<unsigned char> message(data, data + size);
        message.push_back(0x80);
        while (message.size() % 64 != 56) message.push_back(0);
        const std::uint64_t bits = static_cast<std::uint64_t>(size) * 8;
        for (int shift = 56; shift >= 0; shift -= 8) message.push_back(static_cast<unsigned char>(bits >> shift));
        for (std::size_t block = 0; block < message.size(); block += 64) compress(state, message.data() + block);
        std::string out;
        char digits[9];
        for (const std::uint32_t word : state) {
            std::snprintf(digits, sizeof digits, "%08x", word);
            out += digits;
        }
        return out;
    }

private:
    static std::uint32_t rotate(std::uint32_t value, int count) { return (value >> count) | (value << (32 - count)); }
    static void compress(std::array<std::uint32_t, 8>& state, const unsigned char* block) {
        static constexpr std::uint32_t rounds[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        std::uint32_t schedule[64];
        for (int i = 0; i < 16; ++i)
            schedule[i] = static_cast<std::uint32_t>(block[4 * i]) << 24 | static_cast<std::uint32_t>(block[4 * i + 1]) << 16 |
                          static_cast<std::uint32_t>(block[4 * i + 2]) << 8 | block[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t low = rotate(schedule[i - 15], 7) ^ rotate(schedule[i - 15], 18) ^ (schedule[i - 15] >> 3);
            const std::uint32_t high = rotate(schedule[i - 2], 17) ^ rotate(schedule[i - 2], 19) ^ (schedule[i - 2] >> 10);
            schedule[i] = schedule[i - 16] + low + schedule[i - 7] + high;
        }
        auto [a, b, c, d, e, f, g, h] = state;
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t choice = (e & f) ^ (~e & g);
            const std::uint32_t first = h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + choice + rounds[i] + schedule[i];
            const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t second = (rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + majority;
            h = g; g = f; f = e; e = d + first; d = c; c = b; b = a; a = first + second;
        }
        const std::uint32_t mixed[8] = {a, b, c, d, e, f, g, h};
        for (int i = 0; i < 8; ++i) state[i] += mixed[i];
    }
};

constexpr std::uint32_t external_call = 0, external_jump = 1, external_rip = 2;
struct External { std::uint32_t kind, offset; std::uint64_t target; };
struct Block { std::uint64_t rva = 0; std::uint32_t size = 0; std::vector<unsigned char> code; std::vector<External> externals; };

std::vector<Block> read_fixture(const char* path) {
    const std::vector<unsigned char> data = read_file(path);
    check(data.size() > 12 && std::memcmp(data.data(), "SMTETT01", 8) == 0, "fixture header");
    const std::uint32_t count = get<std::uint32_t>(data.data() + 8);
    check(count == 5, "five routines in the Linux fixture: spawn, publish, resize, make, construct");
    std::vector<Block> out;
    std::size_t at = 12;
    for (std::uint32_t i = 0; i < count; ++i) {
        Block b;
        check(at + 12 <= data.size(), "routine record header");
        b.rva = get<std::uint64_t>(data.data() + at);
        b.size = get<std::uint32_t>(data.data() + at + 8);
        at += 12;
        check(at + b.size + 4 <= data.size(), "routine record bytes");
        b.code.assign(data.begin() + static_cast<std::ptrdiff_t>(at), data.begin() + static_cast<std::ptrdiff_t>(at + b.size));
        at += b.size;
        const std::uint32_t n = get<std::uint32_t>(data.data() + at);
        at += 4;
        for (std::uint32_t k = 0; k < n; ++k) {
            check(at + 16 <= data.size(), "external record");
            b.externals.push_back({get<std::uint32_t>(data.data() + at), get<std::uint32_t>(data.data() + at + 4),
                                   get<std::uint64_t>(data.data() + at + 8)});
            at += 16;
        }
        out.push_back(std::move(b));
    }
    check(at == data.size(), "nothing after the last routine");
    return out;
}

std::vector<std::uint64_t> targets_of(const Block& block, std::uint32_t kind) {
    std::vector<std::uint64_t> out;
    for (const auto& e : block.externals) if (e.kind == kind) out.push_back(e.target);
    return out;
}

struct LinuxLayout {
    smt::EngineTaskThreadsLayout feature{};
    std::string spawn_sha, publish_sha, resize_sha, make_sha, construct_sha;
    std::uint64_t make_rva = 0, construct_rva = 0, add = 0, shrink = 0;
    std::uint32_t make_size = 0, construct_size = 0, above_count_offset = 0, below_count_offset = 0, slots_offset = 0;
    std::uint32_t pool_size = 0;
};

LinuxLayout read_layout(const char* manifest_path) {
    const std::vector<unsigned char> bytes = read_file(manifest_path);
    const Json manifest = JsonReader(std::string(bytes.begin(), bytes.end())).document();
    const Json& s = manifest["engine_task_threads"];
    LinuxLayout layout;
    const auto routine = [](const Json& r, std::string& sha) {
        sha = r["sha256"].text();
        return smt::Routine{static_cast<std::uintptr_t>(r["rva"].hex()), static_cast<std::size_t>(r["size"].integer()), nullptr};
    };
    layout.feature.spawn = routine(s["spawn"], layout.spawn_sha);
    layout.feature.publish = routine(s["publish"], layout.publish_sha);
    layout.feature.resize = routine(s["resize"], layout.resize_sha);
    const smt::Routine make = routine(s["make"], layout.make_sha);
    const smt::Routine construct = routine(s["construct"], layout.construct_sha);
    layout.feature.spawn.sha256 = layout.spawn_sha.c_str();
    layout.feature.publish.sha256 = layout.publish_sha.c_str();
    layout.feature.resize.sha256 = layout.resize_sha.c_str();
    layout.make_rva = make.rva;
    layout.make_size = static_cast<std::uint32_t>(make.size);
    layout.construct_rva = construct.rva;
    layout.construct_size = static_cast<std::uint32_t>(construct.size);
    layout.feature.pool_global_rva = static_cast<std::uintptr_t>(s["pool_global"].hex());
    layout.feature.normal_group = static_cast<std::uint32_t>(s["normal_group"].integer());
    layout.feature.count_offset = static_cast<std::uint32_t>(s["count_offset"].hex());
    layout.feature.capacity = static_cast<std::uint32_t>(s["capacity"].integer());
    layout.above_count_offset = static_cast<std::uint32_t>(s["above_count_offset"].hex());
    layout.below_count_offset = static_cast<std::uint32_t>(s["below_count_offset"].hex());
    layout.slots_offset = static_cast<std::uint32_t>(s["slots_offset"].hex());
    layout.pool_size = static_cast<std::uint32_t>(s["pool_size"].hex());
    layout.add = s["add"].hex();
    layout.shrink = s["shrink"].hex();
    return layout;
}

constexpr std::size_t page = 0x1000;
unsigned char* image = nullptr;
std::size_t image_size = 0;
std::set<std::uint64_t> code_pages;

void reserve_image(std::size_t bytes) {
    image_size = (bytes + page - 1) & ~(page - 1);
    void* reserved = mmap(nullptr, image_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    check(reserved != MAP_FAILED, "reserve the fake image");
    image = static_cast<unsigned char*>(reserved);
}

unsigned char* writable(std::uint64_t rva, std::size_t bytes, bool code) {
    const std::uint64_t low = rva & ~(page - 1), high = (rva + bytes + page - 1) & ~(page - 1);
    check(high <= image_size, "inside the fake image");
    check(mprotect(image + low, high - low, PROT_READ | PROT_WRITE) == 0, "make fake pages writable");
    if (code) for (std::uint64_t p = low; p < high; p += page) code_pages.insert(p);
    return image + rva;
}

void seal_code() {
    for (const std::uint64_t p : code_pages)
        check(mprotect(image + p, page, PROT_READ | PROT_EXEC) == 0, "make fake code pages executable");
}

constexpr std::uint64_t spare_stubs = 0x1000, spare_end = 0x3000;
int stubs_placed = 0;
std::set<std::uint64_t> stubbed;
std::vector<std::pair<std::uint64_t, std::uint64_t>> engine_ranges;

void place_stub(std::uint64_t rva, const void* function) {
    if (!stubbed.insert(rva).second) return;
    for (const auto& [start, end] : engine_ranges)
        check(rva + 5 <= start || rva >= end, "a stand-in never overwrites engine bytes");
    const std::uint64_t slot = spare_stubs + 16 * static_cast<std::uint64_t>(stubs_placed++);
    check(slot + 16 <= spare_end, "room for the stubs");
    unsigned char* s = writable(slot, 16, true);
    s[0] = 0x48; s[1] = 0xb8; std::memcpy(s + 2, &function, 8); s[10] = 0xff; s[11] = 0xe0;
    unsigned char* at = writable(rva, 5, true);
    const auto rel = static_cast<std::int32_t>(static_cast<std::int64_t>(slot) - static_cast<std::int64_t>(rva + 5));
    at[0] = 0xe9;
    std::memcpy(at + 1, &rel, 4);
}

const LinuxLayout* L = nullptr;
std::uint32_t core_answer = 4;
std::int32_t logged = -1;
int log_contexts = 0, allocations = 0, constructions = 0, destructions = 0, deletions = 0, shrinks = 0, string_frees = 0;
struct AddCall { std::int32_t count, group; };
std::vector<AddCall> adds;
alignas(64) unsigned char pools[4][0x1000];
int next_pool = 0;

std::uint32_t count_offset_of(std::int32_t group) {
    if (group == 2) return L->above_count_offset;
    if (group == 0) return L->below_count_offset;
    return L->feature.count_offset;
}

std::uint32_t stand_core_count() { return core_answer; }
void stand_log_context(void*, const char*, std::int32_t, std::int32_t) { ++log_contexts; }
void stand_log_format(void*, const char*, std::int32_t count) { logged = count; }
void* stand_aligned_new(std::size_t size, std::size_t alignment) {
    check(size == L->pool_size && size <= sizeof pools[0] && alignment == 64, "make asks for one pool-sized, 64-aligned block");
    ++allocations;
    unsigned char* p = pools[next_pool++ % 4];
    std::memset(p, 0, sizeof pools[0]);
    return p;
}
void stand_name_string(unsigned char* object, const char*) {
    std::memset(object, 0, 0x30);
    unsigned char* inline_buffer = object + 0x20;
    std::memcpy(object + 0x10, &inline_buffer, sizeof inline_buffer);
}
void stand_string_free(void*, void*, std::size_t) { ++string_frees; }
void stand_base_init(unsigned char* pool, void*) {
    ++constructions;
    put<std::int32_t>(pool + L->above_count_offset, 1);
    put<std::int32_t>(pool + L->feature.count_offset, 2);
    put<std::int32_t>(pool + L->below_count_offset, 2);
}
std::int32_t stand_add(unsigned char* pool, std::int32_t count, std::int32_t group) {
    adds.push_back({count, group});
    check(group >= 0 && group <= 2 && count >= 0, "workers added to a group");
    const std::int32_t now = get<std::int32_t>(pool + count_offset_of(group)) + count;
    check(now <= static_cast<std::int32_t>(L->feature.capacity), "never past the group's slots");
    put<std::int32_t>(pool + count_offset_of(group), now);
    return count;
}
void stand_destroy(void*) { ++destructions; }
void stand_aligned_delete(void*, std::size_t alignment) {
    check(alignment == 64, "the pool is deleted with its alignment");
    ++deletions;
}
void stand_shrink(void*, std::int32_t, std::int32_t) { ++shrinks; }
[[noreturn]] void stand_unwind_resume(void*) {
    std::fprintf(stderr, "FAIL: the engine code unwound an exception\n");
    std::_Exit(1);
}

void reset(std::uint32_t answer) {
    core_answer = answer;
    logged = -1;
    adds.clear();
}

std::uint32_t engine_core_answer(std::uint32_t physical, std::uint32_t threads) {
    const std::uint32_t larger = std::max(physical, threads / 2);
    return larger < 5 ? 4 : larger;
}

std::uint64_t added_now() {
    for (const smt::ActivityCounter* c = smt::activity_registry.load(); c; c = c->next()) {
        if (std::strcmp(c->name(), "engine_task_threads")) continue;
        std::uint64_t totals[smt::activity_slots] = {};
        c->totals(totals);
        check(c->slot(0).kind == smt::activity_in_place, "the activity counts workers added, read now");
        return totals[0];
    }
    check(false, "the feature registers its activity counter");
    return 0;
}

bool contains(const char* text, const char* part) { return std::strstr(text, part) != nullptr; }

bool spawn_through_hook(std::int32_t threads) {
    smt::original_engine_spawn = reinterpret_cast<smt::EngineSpawn>(reinterpret_cast<std::uintptr_t>(image + L->feature.spawn.rva));
    return smt::engine_spawn_entry(threads);
}

void check_block(const Block& block, std::uint64_t rva, std::size_t size, const std::string& sha, const char* what) {
    check(block.rva == rva && block.size == size && Sha256::hex(block.code.data(), block.size) == sha, what);
}
}

int main(int argc, char** argv) {
    check(argc == 3, "usage: engine_task_threads_test <manifest.json> <engine_task_threads.bin>");
    check(Sha256::hex(reinterpret_cast<const unsigned char*>("abc"), 3) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "the test's own SHA-256");
    const LinuxLayout layout = read_layout(argv[1]);
    L = &layout;
    const smt::EngineTaskThreadsLayout& F = layout.feature;
    check(F.normal_group == 1 && F.capacity == 64 && F.count_offset + 4 <= layout.pool_size &&
          layout.below_count_offset + 4 <= layout.pool_size && layout.pool_size <= sizeof pools[0] &&
          layout.slots_offset + 8 * F.capacity == F.count_offset, "the layout the model is built on");
    const auto fixture = read_fixture(argv[2]);
    const Block &spawn = fixture[0], &publish = fixture[1], &resize = fixture[2], &make = fixture[3], &construct = fixture[4];
    check_block(spawn, F.spawn.rva, F.spawn.size, layout.spawn_sha, "fixture: the manifest's spawn routine");
    check_block(publish, F.publish.rva, F.publish.size, layout.publish_sha, "fixture: the manifest's inlined publish");
    check_block(resize, F.resize.rva, F.resize.size, layout.resize_sha, "fixture: the manifest's resize routine");
    check_block(make, layout.make_rva, layout.make_size, layout.make_sha, "fixture: the manifest's make routine");
    check_block(construct, layout.construct_rva, layout.construct_size, layout.construct_sha,
                "fixture: the manifest's construct routine");
    check(publish.rva >= spawn.rva && publish.rva + publish.size <= spawn.rva + spawn.size &&
          std::memcmp(spawn.code.data() + (publish.rva - spawn.rva), publish.code.data(), publish.size) == 0,
          "the publish span lies inside the spawn routine, byte for byte");

    const auto spawn_calls = targets_of(spawn, external_call);
    check(spawn_calls.size() == 8 && spawn_calls[3] == make.rva && spawn_calls[4] == spawn_calls[6] &&
          spawn_calls[5] == spawn_calls[7], "the spawn routine's calls: core count, log, log, make, destroy and delete twice");
    for (const auto& e : publish.externals)
        check(e.kind != external_rip || e.target == F.pool_global_rva, "the inlined publish reads and writes only the pool global");
    check(targets_of(publish, external_rip).size() == 3, "the inlined publish reads the pool global once and stores it on two paths");
    const auto make_calls = targets_of(make, external_call);
    check(make_calls.size() == 7 && make_calls[2] == construct.rva && make_calls[3] == make_calls[4] &&
          make_calls[5] == spawn_calls[5], "make's calls: new, the name, construct, string frees, delete, unwind");
    const auto construct_calls = targets_of(construct, external_call);
    check(construct_calls.size() == 8 && construct_calls[2] == layout.add && construct_calls[3] == layout.add &&
          construct_calls[1] == make_calls[3] && construct_calls[6] == spawn_calls[4] &&
          construct_calls[5] == make_calls[6] && construct_calls[7] == make_calls[6],
          "construct's calls: base initialisation, string free, add twice, unwinding");
    const auto resize_jumps = targets_of(resize, external_jump), resize_calls = targets_of(resize, external_call);
    check(resize.externals.size() == 2 && resize_jumps.size() == 1 && resize_jumps[0] == layout.add && resize_calls.size() == 1 &&
          resize_calls[0] == layout.shrink, "resize reaches nothing but its tail jump to add and its call of shrink");

    std::uint64_t highest = F.pool_global_rva + 8;
    for (const Block& b : fixture) {
        highest = std::max<std::uint64_t>(highest, b.rva + b.size);
        engine_ranges.emplace_back(b.rva, b.rva + b.size);
        for (const auto& e : b.externals) highest = std::max<std::uint64_t>(highest, e.target + 8);
    }
    for (const auto& [start, end] : engine_ranges) check(start >= spare_end, "the stubs' spare area holds no engine code");
    reserve_image(highest + 2 * page);
    for (const Block& b : fixture) std::memcpy(writable(b.rva, b.size, true), b.code.data(), b.size);
    writable(F.pool_global_rva, 8, false);
    place_stub(spawn_calls[0], reinterpret_cast<const void*>(&stand_core_count));
    place_stub(spawn_calls[1], reinterpret_cast<const void*>(&stand_log_context));
    place_stub(spawn_calls[2], reinterpret_cast<const void*>(&stand_log_format));
    place_stub(spawn_calls[4], reinterpret_cast<const void*>(&stand_destroy));
    place_stub(spawn_calls[5], reinterpret_cast<const void*>(&stand_aligned_delete));
    place_stub(make_calls[0], reinterpret_cast<const void*>(&stand_aligned_new));
    place_stub(make_calls[1], reinterpret_cast<const void*>(&stand_name_string));
    place_stub(make_calls[3], reinterpret_cast<const void*>(&stand_string_free));
    place_stub(make_calls[6], reinterpret_cast<const void*>(&stand_unwind_resume));
    place_stub(construct_calls[0], reinterpret_cast<const void*>(&stand_base_init));
    place_stub(layout.add, reinterpret_cast<const void*>(&stand_add));
    place_stub(layout.shrink, reinterpret_cast<const void*>(&stand_shrink));
    seal_code();
    auto& pool_global = *reinterpret_cast<unsigned char**>(image + F.pool_global_rva);
    const auto start_job_system = reinterpret_cast<bool (*)(std::int32_t)>(reinterpret_cast<std::uintptr_t>(image + F.spawn.rva));
    const auto engine_resize = reinterpret_cast<void (*)(void*, std::int32_t, std::int32_t)>(
        reinterpret_cast<std::uintptr_t>(image + F.resize.rva));
    const auto normal = [&]() { return get<std::int32_t>(pool_global + F.count_offset); };
    const auto below = [&]() { return get<std::int32_t>(pool_global + layout.below_count_offset); };

    check(smt::engine_task_threads_target(8, 64) == 7 && smt::engine_task_threads_target(4, 64) == 3, "target: threads less one");
    check(smt::engine_task_threads_target(64, 64) == 31 && smt::engine_task_threads_target(33, 64) == 31, "target: at most 31");
    check(smt::engine_task_threads_target(16, 8) == 7 && smt::engine_task_threads_target(5, 2) == 1, "target: below the slots");
    check(smt::engine_task_threads_target(2, 64) == 1 && smt::engine_task_threads_target(1, 64) == 0 &&
          smt::engine_task_threads_target(0, 64) == 0 && smt::engine_task_threads_target(8, 1) == 0, "target: tiny machines");

    reset(engine_core_answer(4, 8));
    check(pool_global == nullptr, "no pool before the first start");
    check(start_job_system(-1), "the engine's spawn returns true");
    check(logged == 3 && log_contexts == 1 && adds.size() == 2 && adds[0].count == 1 && adds[0].group == 1 &&
          adds[1].count == 1 && adds[1].group == 0,
          "the engine alone: 3 workers logged, construct adds one each to the normal and below-normal groups");
    check(pool_global == pools[0] && normal() == 3 && below() == 3 && allocations == 1 && constructions == 1 &&
          destructions == 0 && deletions == 0 && string_frees == 0,
          "the engine alone allocates, builds and publishes one pool with 3 normal workers");

    adds.clear();
    engine_resize(pool_global, 2, 1);
    check(adds.empty() && shrinks == 1 && normal() == 3, "the engine's resize asked for fewer calls its shrink, never add");
    engine_resize(pool_global, -1, 1);
    check(adds.empty() && shrinks == 1, "the engine's resize ignores a negative count");
    engine_resize(pool_global, 3, 1);
    check(adds.empty() && shrinks == 2, "the engine's resize at the same count calls its shrink with nothing to remove");
    shrinks = 0;

    smt::configure_engine_task_threads(image, F, 8);
    check(smt::note_engine_task_threads_running(), "a running pool is noted (an injected start)");
    check(contains(smt::engine_task_threads_line(), "already runs") && contains(smt::engine_task_threads_line(), "keeps its 3"),
          "the injected start's line");
    check(!log_lines.empty() && log_lines.back() == smt::engine_task_threads_line(), "the line went to the log");

    reset(engine_core_answer(4, 8));
    check(spawn_through_hook(-1), "the spawn returns true behind the hook");
    check(destructions == 1 && deletions == 1 && pool_global == pools[1], "the engine replaced its old pool");
    check(logged == 3 && adds.size() == 3 && adds[2].count == 4 && adds[2].group == 1, "the resize added 4 to the normal group");
    check(normal() == 7 && below() == 3, "7 normal workers; the below-normal group keeps the engine's 3");
    auto r = smt::engine_task_threads_last();
    check(r.pool && r.before == 3 && r.target == 7 && r.after == 7 && r.resized, "the result: from 3 to 7");
    check(contains(smt::engine_task_threads_line(), "grew from 3 to 7 workers (8 hardware threads)") &&
          contains(smt::engine_task_threads_line(), "up to 8 tasks") && !contains(smt::engine_task_threads_line(), "short"),
          "the line names both counts and the tasks");
    check(added_now() == 4, "the activity reads 4 workers added");

    smt::configure_engine_task_threads(image, F, 8);
    reset(engine_core_answer(8, 8));
    check(spawn_through_hook(-1) && logged == 7 && adds.size() == 2 && normal() == 7, "8 cores: the engine's 7 kept");
    r = smt::engine_task_threads_last();
    check(!r.resized && r.before == 7 && r.after == 7 && contains(smt::engine_task_threads_line(), "keeps its 7 workers"),
          "8 cores: no resize, and the line says so");
    check(added_now() == 0, "the activity reads no worker added (NO WORK)");

    smt::configure_engine_task_threads(image, F, 4);
    reset(engine_core_answer(2, 4));
    check(spawn_through_hook(-1) && logged == 3 && normal() == 3 && !smt::engine_task_threads_last().resized && shrinks == 0,
          "2 cores, 4 threads: the engine's core floor of 4 starts 3, kept, nothing shrunk");
    smt::configure_engine_task_threads(image, F, 1);
    reset(engine_core_answer(1, 1));
    check(spawn_through_hook(-1) && logged == 3 && normal() == 3 && !smt::engine_task_threads_last().resized && shrinks == 0,
          "one thread: the engine's count kept");

    smt::configure_engine_task_threads(image, F, 8);
    reset(engine_core_answer(4, 8));
    check(spawn_through_hook(6) && logged == 4 && adds.size() == 3 && adds[0].count == 2 && adds[0].group == 1,
          "threads=6: the engine clamps it to its 4 cores");
    r = smt::engine_task_threads_last();
    check(r.before == 4 && r.after == 7 && adds.back().count == 3, "threads=6: grown from 4 to 7");
    reset(engine_core_answer(4, 8));
    check(spawn_through_hook(2) && logged == 4 && smt::engine_task_threads_last().before == 4 && normal() == 7,
          "threads=2: the engine raises it to 4; grown to 7");
    reset(engine_core_answer(16, 32));
    check(spawn_through_hook(12) && logged == 12 && smt::engine_task_threads_last().before == 12 && normal() == 12 &&
          !smt::engine_task_threads_last().resized,
          "threads=12 on 16 cores: the engine keeps 12, more than the 7 asked of 8 threads, and the hook keeps it");

    smt::configure_engine_task_threads(image, F, 64);
    reset(engine_core_answer(32, 64));
    check(spawn_through_hook(-1) && logged == 31 && normal() == 31 && !smt::engine_task_threads_last().resized, "32 cores: 31 kept");
    reset(engine_core_answer(4, 8));
    check(spawn_through_hook(-1) && normal() == 31 && smt::engine_task_threads_last().before == 3, "64 threads: grown to the cap of 31");

    struct Machine { std::uint32_t cores, threads; };
    const Machine machines[] = {{1, 1}, {1, 2}, {2, 2}, {2, 4}, {3, 3}, {4, 4}, {3, 6}, {6, 6}, {4, 8}, {6, 12},
                                {8, 8}, {8, 16}, {12, 24}, {16, 16}, {16, 32}, {24, 32}, {32, 64}};
    int grown = 0, kept = 0;
    for (const Machine& m : machines) {
        smt::configure_engine_task_threads(image, F, m.threads);
        const std::uint32_t answer = engine_core_answer(m.cores, m.threads);
        reset(answer);
        const std::int32_t engine = static_cast<std::int32_t>(answer) - 1, before = std::max(engine, 2);
        const std::int32_t target = smt::engine_task_threads_target(m.threads, F.capacity);
        char what[160];
        std::snprintf(what, sizeof what, "%u cores, %u threads: the engine's %d, the target %d", m.cores, m.threads, engine, target);
        check(spawn_through_hook(-1) && logged == engine && normal() == std::max(before, target) && shrinks == 0, what);
        const auto got = smt::engine_task_threads_last();
        check(got.before == before && got.resized == (target > before), what);
        if (m.threads <= 4)
            check(!got.resized && normal() == engine && contains(smt::engine_task_threads_line(), "nothing to add"), what);
        (got.resized ? grown : kept) += 1;
    }
    check(grown == 7 && kept == 10, "the table: seven machines grown and ten kept, as with the engine's floor of 3 workers");

    pool_global = nullptr;
    adds.clear();
    r = smt::grow_engine_task_threads();
    check(!r.pool && !r.resized && adds.empty() && contains(smt::engine_task_threads_line(), "published no task pool"), "no pool");
    check(!smt::note_engine_task_threads_running(), "no pool: nothing to note");
    alignas(64) unsigned char odd[0x1000] = {};
    pool_global = odd;
    put<std::int32_t>(odd + F.count_offset, static_cast<std::int32_t>(F.capacity));
    r = smt::grow_engine_task_threads();
    check(r.pool && !r.resized && adds.empty() && contains(smt::engine_task_threads_line(), "outside"), "a count outside the slots");
    put<std::int32_t>(odd + F.count_offset, -1);
    r = smt::grow_engine_task_threads();
    check(!r.resized && adds.empty(), "a negative count");

    smt::EngineTaskThreadsLayout wrong = F;
    wrong.normal_group = 0;
    smt::configure_engine_task_threads(image, wrong, 8);
    reset(engine_core_answer(4, 8));
    check(spawn_through_hook(-1), "the spawn behind a wrong layout");
    r = smt::engine_task_threads_last();
    check(r.resized && r.before == 3 && r.after == 3 && normal() == 3 && below() == 7 &&
          contains(smt::engine_task_threads_line(), "stopped short"),
          "the wrong group: the below-normal group grew, the normal one did not, and the line says the resize stopped short");

    std::printf("engine task threads (Linux): the engine's spawn (with its inlined publish), make, construct and resize "
                "over a model pool; 3 grown to 7 on 4 cores and 8 threads, kept where nothing is spare, capped at 31, 17 "
                "machines from 1 to 64 threads (%d grown, %d kept; the core floor of 4 starts at least 3), launch options "
                "below, within and above the cores, a second start, an injected start, no pool, a count outside the slots, "
                "the wrong group, the engine's own shrink path; passed\n", grown, kept);
    return 0;
}
