#include "define_tuning.hpp"
#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "dll_files.hpp"
#include <sys/mman.h>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

namespace {
int failures = 0;
int passes = 0;

void expect(bool ok, const std::string& what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what.c_str());
    ok ? ++passes : ++failures;
}

[[noreturn]] void give_up(const std::string& why) {
    std::fprintf(stderr, "FAIL: %s\n", why.c_str());
    std::exit(1);
}

std::vector<std::string> dll_log_lines;
std::vector<std::string> engine_log_texts;
}

namespace smt {
__attribute__((weak)) void append_dll_log(const char* line) noexcept { dll_log_lines.emplace_back(line); }
}

namespace {
struct FixtureRoutine {
    std::uintptr_t rva = 0;
    std::string sha256;
    std::vector<unsigned char> bytes;
};

struct FixtureDefine {
    std::string name, section, file_text;
    smt::DefineTuning tuning{};
};

struct Fixture {
    std::string build_id;
    std::size_t image_size = 0;
    std::deque<std::string> text_pool;
    smt::DefineReaders readers{};
    std::vector<FixtureDefine> defines;
    std::vector<smt::DefineTuning> table;
    std::map<std::string, FixtureRoutine> routines;
    std::vector<std::pair<std::string, std::uintptr_t>> stand_ins;
    std::vector<std::pair<std::uintptr_t, std::vector<unsigned char>>> strings;

    const char* keep(const std::string& text) { return text_pool.emplace_back(text).c_str(); }
};

std::vector<unsigned char> from_hex(const std::string& hex) {
    if (hex.size() % 2) give_up("fixture routine hex has an odd length");
    std::vector<unsigned char> bytes(hex.size() / 2);
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<unsigned char>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
    return bytes;
}

std::uintptr_t parse_address(const std::string& text) { return static_cast<std::uintptr_t>(std::stoull(text, nullptr, 16)); }

smt::DefineKind parse_kind(const std::string& kind) {
    if (kind == "int32") return smt::DefineKind::int32;
    if (kind == "fixed64") return smt::DefineKind::fixed64;
    give_up("unknown define kind " + kind);
}

Fixture read_fixture(const char* path, const char* build_id) {
    std::ifstream file(path);
    if (!file) give_up(std::string("fixture opens: ") + path);
    Fixture fixture;
    std::string line, header;
    std::getline(file, header);
    if (header != "smt-define-tuning-fixture 1") give_up("fixture has the Linux define-tuning header");
    while (std::getline(file, line)) {
        std::istringstream fields(line);
        std::string tag;
        fields >> tag;
        if (tag == "build") {
            fields >> fixture.build_id >> fixture.image_size;
        } else if (tag == "reader") {
            std::string kind, rva, sha;
            std::size_t size;
            fields >> kind >> rva >> size >> sha;
            smt::Routine routine{parse_address(rva), size, fixture.keep(sha)};
            (parse_kind(kind) == smt::DefineKind::int32 ? fixture.readers.int32 : fixture.readers.fixed64) = routine;
        } else if (tag == "define") {
            FixtureDefine define;
            std::string thunk_rva, thunk_sha, global_rva, kind;
            std::size_t thunk_size;
            fields >> define.name >> define.section >> thunk_rva >> thunk_size >> thunk_sha >> global_rva >> kind >>
                define.tuning.vanilla >> define.tuning.tuned >> define.file_text;
            define.tuning.name = fixture.keep(define.name);
            define.tuning.thunk = {parse_address(thunk_rva), thunk_size, fixture.keep(thunk_sha)};
            define.tuning.global_rva = parse_address(global_rva);
            define.tuning.kind = parse_kind(kind);
            fixture.defines.push_back(define);
        } else if (tag == "routine") {
            std::string role, rva, hex;
            FixtureRoutine routine;
            std::size_t size;
            fields >> role >> rva >> size >> routine.sha256 >> hex;
            routine.rva = parse_address(rva);
            routine.bytes = from_hex(hex);
            if (routine.bytes.size() != size) give_up("fixture routine " + role + " has its stated size");
            fixture.routines[role] = routine;
        } else if (tag == "standin") {
            std::string symbol, rva;
            fields >> symbol >> rva;
            fixture.stand_ins.emplace_back(symbol, parse_address(rva));
        } else if (tag == "data") {
            std::string rva, hex;
            fields >> rva >> hex;
            fixture.strings.emplace_back(parse_address(rva), from_hex(hex));
        } else if (!tag.empty()) {
            give_up("unknown fixture line " + tag);
        }
        if (fields.fail()) give_up("fixture line is complete: " + line);
    }
    if (fixture.build_id != build_id) give_up("fixture belongs to the named build");
    for (const auto& define : fixture.defines) fixture.table.push_back(define.tuning);
    return fixture;
}

int host_strcmp(const char* left, const char* right) { return std::strcmp(left, right); }
const char* host_strchr(const char* text, int character) { return std::strchr(text, character); }
int host_sscanf(const char* text, const char* format, ...) {
    va_list arguments;
    va_start(arguments, format);
    const int read = std::vsscanf(text, format, arguments);
    va_end(arguments);
    return read;
}
void engine_log_stand_in(void*, const char* text) { engine_log_texts.emplace_back(text ? text : ""); }

std::uintptr_t stand_in_for(const std::string& symbol) {
    if (symbol == "strcmp") return reinterpret_cast<std::uintptr_t>(&host_strcmp);
    if (symbol == "strchr") return reinterpret_cast<std::uintptr_t>(&host_strchr);
    if (symbol == "__isoc99_sscanf") return reinterpret_cast<std::uintptr_t>(&host_sscanf);
    if (symbol == "engine") return reinterpret_cast<std::uintptr_t>(&engine_log_stand_in);
    give_up("no stand-in for " + symbol);
}

class FakeImage {
public:
    explicit FakeImage(std::size_t size) : size_(size) {
        void* mapping = mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                             -1, 0);
        if (mapping == MAP_FAILED) give_up("fake image mapped");
        base_ = static_cast<unsigned char*>(mapping);
    }
    ~FakeImage() { munmap(base_, size_); }
    FakeImage(const FakeImage&) = delete;
    FakeImage& operator=(const FakeImage&) = delete;

    unsigned char* base() const { return base_; }
    unsigned char& operator[](std::uintptr_t rva) const { return base_[rva]; }
    void place(std::uintptr_t rva, const std::vector<unsigned char>& bytes) {
        if (rva + bytes.size() > size_) give_up("fixture bytes lie inside the image");
        std::memcpy(base_ + rva, bytes.data(), bytes.size());
    }
    void jump_to_host(std::uintptr_t rva, std::uintptr_t target) {
        std::vector<unsigned char> jump{0xff, 0x25, 0, 0, 0, 0};
        for (int i = 0; i < 8; ++i) jump.push_back(static_cast<unsigned char>(target >> (8 * i)));
        place(rva, jump);
    }
    template <class T> T value_at(std::uintptr_t rva) const {
        T value;
        std::memcpy(&value, base_ + rva, sizeof value);
        return value;
    }
    template <class T> void store_at(std::uintptr_t rva, T value) { std::memcpy(base_ + rva, &value, sizeof value); }

private:
    unsigned char* base_ = nullptr;
    std::size_t size_ = 0;
};

struct DefinesTableLayout {
    static constexpr std::size_t state_tables = 0x10, state_table_count = 0x1c, state_size = 0x20;
    static constexpr std::size_t table_name = 0x18, table_entries = 0x40, table_entry_count = 0x4c;
    static constexpr std::size_t table_arrays = 0x58, table_array_count = 0x64, table_size = 0x68;
    static constexpr std::size_t entry_name = 0x10, entry_value_text = 0x40, entry_stride = 0x150;
};

template <class T> void put(unsigned char* at, T value) { std::memcpy(at, &value, sizeof value); }

class EngineDefines {
public:
    void set(const std::string& section, const std::string& key, const std::string& text) { values_[section][key] = text; }

    void* state() {
        strings_.clear();
        entries_.clear();
        tables_.clear();
        table_pointers_.clear();
        for (const auto& [section, keys] : values_) {
            auto& entries = entries_.emplace_back(keys.size() * DefinesTableLayout::entry_stride, 0);
            std::size_t slot = 0;
            for (const auto& [key, text] : keys) {
                unsigned char* entry = entries.data() + slot++ * DefinesTableLayout::entry_stride;
                put(entry + DefinesTableLayout::entry_name, strings_.emplace_back(key).c_str());
                put(entry + DefinesTableLayout::entry_value_text, strings_.emplace_back(text).c_str());
            }
            auto& table = tables_.emplace_back(DefinesTableLayout::table_size, 0);
            put(table.data() + DefinesTableLayout::table_name, strings_.emplace_back(section).c_str());
            put(table.data() + DefinesTableLayout::table_entries, entries.data());
            put(table.data() + DefinesTableLayout::table_entry_count, static_cast<std::int32_t>(keys.size()));
            put(table.data() + DefinesTableLayout::table_arrays, static_cast<void*>(nullptr));
            put(table.data() + DefinesTableLayout::table_array_count, std::int32_t{0});
        }
        for (auto& table : tables_) table_pointers_.push_back(table.data());
        state_.assign(DefinesTableLayout::state_size, 0);
        put(state_.data() + DefinesTableLayout::state_tables, table_pointers_.data());
        put(state_.data() + DefinesTableLayout::state_table_count, static_cast<std::int32_t>(table_pointers_.size()));
        return state_.data();
    }

private:
    std::map<std::string, std::map<std::string, std::string>> values_;
    std::deque<std::string> strings_;
    std::vector<std::vector<unsigned char>> entries_, tables_;
    std::vector<void*> table_pointers_;
    std::vector<unsigned char> state_;
};

std::string modded_text(const FixtureDefine& define) {
    if (define.tuning.kind == smt::DefineKind::int32) return std::to_string(define.tuning.vanilla + 1);
    const std::int64_t modded = define.tuning.vanilla + 1;
    char text[32];
    std::snprintf(text, sizeof text, "%lld.%05lld", static_cast<long long>(modded / 100000),
                  static_cast<long long>(modded % 100000));
    return text;
}

void write_rule() {
    const smt::DefineTuning int_define{"I", {}, 0, smt::DefineKind::int32, 5, 10};
    const smt::DefineTuning fixed_define{"F", {}, 0, smt::DefineKind::fixed64, 105000, 110000};
    struct { std::int32_t before, value, after; } ints{-1, 5, -1};
    expect(smt::tune_define(int_define, &ints.value) && ints.value == 10, "int32 vanilla value is tuned");
    expect(ints.before == -1 && ints.after == -1, "int32 write stays inside the global");
    expect(!smt::tune_define(int_define, &ints.value) && ints.value == 10, "tuning twice changes nothing");
    ints.value = 3;
    expect(!smt::tune_define(int_define, &ints.value) && ints.value == 3, "a mod's int32 value is kept");
    struct { std::int64_t before, value, after; } fixed{-1, 105000, -1};
    expect(smt::tune_define(fixed_define, &fixed.value) && fixed.value == 110000, "fixed64 vanilla value is tuned");
    expect(fixed.before == -1 && fixed.after == -1, "fixed64 write stays inside the global");
    fixed.value = 120000;
    expect(!smt::tune_define(fixed_define, &fixed.value) && fixed.value == 120000, "a mod's fixed64 value is kept");
    fixed.value = 0;
    expect(!smt::tune_define(fixed_define, &fixed.value) && fixed.value == 0, "an unloaded define is left for the reader");
}

void sysv_thunk_decoder() {
    unsigned char thunk[29] = {0x48, 0x89, 0xf7, 0x48, 0x8d, 0x35, 0, 2, 0, 0, 0x48, 0x8d, 0x15, 0, 3, 0, 0,
                               0x48, 0x8d, 0x0d, 0, 1, 0, 0, 0xe9, 0, 4, 0, 0};
    const std::uintptr_t at = 0x1000;
    const smt::DefineReaders readers{{at + 29 + 0x400, 1, "x"}, {0x9999, 1, "y"}};
    const smt::DefineTuning define{"D", {at, 29, "z"}, at + 24 + 0x100, smt::DefineKind::int32, 1, 2};
    expect(smt::thunk_names_define(thunk, at, define, readers), "decoder reads the global and reader of a clang thunk");
    auto other = define;
    other.global_rva += 4;
    expect(!smt::thunk_names_define(thunk, at, other, readers), "decoder refuses another global");
    other = define;
    other.kind = smt::DefineKind::fixed64;
    expect(!smt::thunk_names_define(thunk, at, other, readers), "decoder refuses a thunk of the other reader");
    thunk[24] = 0xe8;
    expect(!smt::thunk_names_define(thunk, at, define, readers), "decoder refuses a call where the jump belongs");
    const unsigned char win64[29] = {0x48, 0x8b, 0xca, 0x4c, 0x8d, 0x0d, 0, 1, 0, 0, 0x48, 0x8d, 0x15, 0, 2, 0, 0,
                                     0x4c, 0x8d, 0x05, 0, 3, 0, 0, 0xe9, 0, 4, 0, 0};
    const smt::DefineTuning win64_define{"W", {at, 29, "z"}, at + 10 + 0x100, smt::DefineKind::int32, 1, 2};
    expect(!smt::thunk_names_define(win64, at, win64_define, readers), "decoder refuses the Win64 thunk shape on Linux");
}

const FixtureRoutine& routine(const Fixture& fixture, const std::string& role) {
    const auto found = fixture.routines.find(role);
    if (found == fixture.routines.end()) give_up("fixture holds routine " + role);
    return found->second;
}

std::int64_t global_value(const FakeImage& image, const smt::DefineTuning& define) {
    return define.kind == smt::DefineKind::int32 ? std::int64_t{image.value_at<std::int32_t>(define.global_rva)}
                                                 : image.value_at<std::int64_t>(define.global_rva);
}

void set_global(FakeImage& image, const smt::DefineTuning& define, std::int64_t value) {
    if (define.kind == smt::DefineKind::int32) image.store_at(define.global_rva, static_cast<std::int32_t>(value));
    else image.store_at(define.global_rva, value);
}

std::uintptr_t reader_entry(const smt::DefineTuning& define, void* state, const char* section, const char* key,
                            void* destination) {
    return define.kind == smt::DefineKind::int32 ? smt::int32_reader_entry(state, section, key, destination)
                                                 : smt::fixed64_reader_entry(state, section, key, destination);
}

void reviewed_build(Fixture& fixture) {
    FakeImage image(fixture.image_size);
    for (const auto& [role, code] : fixture.routines) {
        char hex[65];
        expect(smt::sha256_memory(code.bytes.data(), code.bytes.size(), hex) && code.sha256 == hex,
               "fixture routine " + role + " hashes as recorded");
        image.place(code.rva, code.bytes);
    }
    for (const auto& [symbol, rva] : fixture.stand_ins) image.jump_to_host(rva, stand_in_for(symbol));
    for (const auto& [rva, bytes] : fixture.strings) image.place(rva, bytes);

    smt::BuildAdapter build{};
    build.id = fixture.build_id.c_str();
    build.image_size = static_cast<std::uint32_t>(fixture.image_size);
    build.defines = fixture.table.data();
    build.define_count = fixture.table.size();
    build.define_readers = fixture.readers;
    expect(build.define_count == 3, "the fixture lists the three tuned defines");
    expect(smt::defines_match(image.base(), build), "reviewed readers and clang thunks match");
    for (const auto& define : fixture.table) {
        expect(routine(fixture, std::string("thunk:") + define.name).rva == define.thunk.rva,
               std::string(define.name) + ": the fixture thunk is the reviewed one");
        for (std::size_t offset : {22u, 7u}) {
            auto& byte = image[define.thunk.rva + offset];
            byte ^= 1;
            expect(!smt::defines_match(image.base(), build),
                   std::string(define.name) + ": a changed thunk byte at +" + std::to_string(offset) + " is refused");
            byte ^= 1;
        }
    }
    image[build.define_readers.fixed64.rva + 40] ^= 1;
    expect(!smt::defines_match(image.base(), build), "a changed reader byte is refused");
    image[build.define_readers.fixed64.rva + 40] ^= 1;
    expect(smt::defines_match(image.base(), build), "the restored image matches again");

    EngineDefines engine;
    for (const auto& define : fixture.defines) engine.set(define.section, define.name, define.file_text);
    using HelperRead = void (*)(void* helper, void* reader_state);
    for (const auto& define : fixture.defines) {
        const auto& tuning = define.tuning;
        const std::size_t width = tuning.kind == smt::DefineKind::int32 ? 4 : 8;
        image.store_at(tuning.global_rva + width, std::uint64_t{0x5a5a5a5a5a5a5a5aull});
        reinterpret_cast<HelperRead>(image.base() + tuning.thunk.rva)(nullptr, engine.state());
        expect(global_value(image, tuning) == tuning.vanilla,
               define.name + ": the engine's own thunk and reader store the vanilla value of '" + define.file_text + "'");
        expect(image.value_at<std::uint64_t>(tuning.global_rva + width) == 0x5a5a5a5a5a5a5a5aull,
               define.name + ": the engine reader writes only the global's width");
        image.store_at(tuning.global_rva + width, std::uint64_t{0});
        set_global(image, tuning, 0);
    }

    smt::configure_define_tuning(image.base(), fixture.table.data(), fixture.table.size());
    smt::original_int32_reader = reinterpret_cast<smt::DefineReader>(image.base() + fixture.readers.int32.rva);
    smt::original_fixed64_reader = reinterpret_cast<smt::DefineReader>(image.base() + fixture.readers.fixed64.rva);
    const auto writes_before = smt::tuned_define_writes();
    expect(smt::tune_loaded_defines() == 0, "nothing is written before the game read its defines");
    auto read = [&](const FixtureDefine& define, const std::string& text) {
        engine.set(define.section, define.name, text);
        void* global = image.base() + define.tuning.global_rva;
        reader_entry(define.tuning, engine.state(), define.section.c_str(), define.name.c_str(), global);
        return global_value(image, define.tuning);
    };
    for (const auto& define : fixture.defines) {
        expect(read(define, define.file_text) == define.tuning.tuned, define.name + ": a vanilla read through the hook is tuned");
        expect(read(define, modded_text(define)) == define.tuning.vanilla + 1,
               define.name + ": a modded value '" + modded_text(define) + "' is kept");
        expect(read(define, define.file_text) == define.tuning.tuned, define.name + ": a later vanilla read is tuned again");
    }
    expect(smt::tuned_define_writes() - writes_before == 2 * fixture.table.size(), "each vanilla read wrote once");

    const auto& first = fixture.defines.front();
    std::int32_t stranger = 0;
    smt::int32_reader_entry(engine.state(), first.section.c_str(), first.name.c_str(), &stranger);
    expect(stranger == first.tuning.vanilla, "the same define read into another global is passed through untouched");
    engine_log_texts.clear();
    std::int32_t unknown = -7;
    smt::int32_reader_entry(engine.state(), first.section.c_str(), "NOT_A_DEFINE", &unknown);
    bool reported = false;
    for (const auto& text : engine_log_texts) reported |= text == "Could not find define %s in table %s or wrong format";
    expect(unknown == -7 && reported, "an unknown define reaches the engine's own error report and writes nothing");

    for (const auto& define : fixture.defines) read(define, modded_text(define));
    for (const auto& define : fixture.defines) set_global(image, define.tuning, define.tuning.vanilla);
    expect(smt::tune_loaded_defines() == fixture.table.size(), "loaded vanilla defines are tuned at initialization");
    read(first, modded_text(first));
    const auto writes_restoring = smt::tuned_define_writes();
    expect(smt::restore_tuned_defines() == fixture.table.size() - 1, "every tuned define is restored, a mod's value is not");
    expect(global_value(image, first.tuning) == first.tuning.vanilla + 1, "a mod's value survives the restore");
    for (std::size_t i = 1; i < fixture.defines.size(); ++i)
        expect(global_value(image, fixture.defines[i].tuning) == fixture.defines[i].tuning.vanilla,
               fixture.defines[i].name + ": a restored define holds its vanilla value");
    expect(smt::restore_tuned_defines() == 0, "restoring twice changes nothing");
    expect(smt::tuned_define_writes() == writes_restoring, "a restore is not counted as a tuning write");
    smt::configure_define_tuning(nullptr, nullptr, 0);
    smt::original_int32_reader = nullptr;
    smt::original_fixed64_reader = nullptr;
}

void generated_adapter(const Fixture& fixture) {
    const auto* build = smt::find_build_id(fixture.build_id.c_str());
    if (!build || !(build->features & smt::define_tuning)) {
        std::printf("NOTE: the generated adapter of %s does not offer define tuning yet; fixture checked alone\n",
                    fixture.build_id.c_str());
        return;
    }
    bool same = build->define_count == fixture.table.size() &&
                build->define_readers.int32.rva == fixture.readers.int32.rva &&
                build->define_readers.fixed64.rva == fixture.readers.fixed64.rva &&
                std::strcmp(build->define_readers.int32.sha256, fixture.readers.int32.sha256) == 0 &&
                std::strcmp(build->define_readers.fixed64.sha256, fixture.readers.fixed64.sha256) == 0;
    for (std::size_t i = 0; same && i < fixture.table.size(); ++i) {
        const auto& ours = fixture.table[i];
        const auto& theirs = build->defines[i];
        same = std::strcmp(ours.name, theirs.name) == 0 && ours.thunk.rva == theirs.thunk.rva &&
               ours.thunk.size == theirs.thunk.size && std::strcmp(ours.thunk.sha256, theirs.thunk.sha256) == 0 &&
               ours.global_rva == theirs.global_rva && ours.kind == theirs.kind && ours.vanilla == theirs.vanilla &&
               ours.tuned == theirs.tuned;
    }
    expect(same, "the generated adapter holds exactly the proven define table");
}
}

int main(int argc, char** argv) {
    if (argc != 3) give_up("usage: define_tuning_test <build-id> <define_tuning_linux.fixture>");
    Fixture fixture = read_fixture(argv[2], argv[1]);
    write_rule();
    sysv_thunk_decoder();
    reviewed_build(fixture);
    generated_adapter(fixture);
    std::printf("define tuning: %zu defines, %d checks passed, %d failed\n", fixture.table.size(), passes, failures);
    return failures ? 1 : 0;
}
