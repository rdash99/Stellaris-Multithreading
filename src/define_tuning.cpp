#include "define_tuning.hpp"
#include "feature_activity.hpp"
#include "build_guard.hpp"
#include <atomic>
#include <cstring>

namespace smt {
DefineReader original_int32_reader = nullptr;
DefineReader original_fixed64_reader = nullptr;

namespace {
// Written once by configure_define_tuning, before any hook is enabled; read-only afterwards.
unsigned char* image_base = nullptr;
const DefineTuning* table = nullptr;
std::size_t table_count = 0;
std::atomic<std::size_t> writes{0};

std::int32_t displacement(const unsigned char* code, std::size_t offset) noexcept {
    std::int32_t value;
    std::memcpy(&value, code + offset, sizeof(value));
    return value;
}

void tune_destination(DefineKind kind, void* destination) noexcept {
    if (!image_base) return;
    for (std::size_t i = 0; i < table_count; ++i)
        if (table[i].kind == kind && image_base + table[i].global_rva == destination) {
            tune_define(table[i], destination);
            return;
        }
}
}

bool thunk_names_define(const unsigned char* code, std::uintptr_t thunk_rva, const DefineTuning& define,
                        const DefineReaders& readers) noexcept {
#if defined(_WIN32)
    // mov rcx,rdx / lea r9,[rip+global] / lea rdx,[rip+section] / lea r8,[rip+key] / jmp reader
    static constexpr unsigned char shape[][4] = {{0x48, 0x8b, 0xca, 0}, {0x4c, 0x8d, 0x0d, 0}, {0x48, 0x8d, 0x15, 0},
                                                 {0x4c, 0x8d, 0x05, 0}};
    constexpr std::size_t global_displacement_at = 6;
#else
    static constexpr unsigned char shape[][4] = {{0x48, 0x89, 0xf7, 0}, {0x48, 0x8d, 0x35, 0}, {0x48, 0x8d, 0x15, 0},
                                                 {0x48, 0x8d, 0x0d, 0}};
    constexpr std::size_t global_displacement_at = 20;
#endif
    static constexpr std::size_t at[] = {0, 3, 10, 17};
    for (std::size_t i = 0; i < 4; ++i)
        if (std::memcmp(code + at[i], shape[i], 3) != 0) return false;
    if (code[24] != 0xe9) return false;
    const auto global = thunk_rva + global_displacement_at + 4 +
                        static_cast<std::intptr_t>(displacement(code, global_displacement_at));
    const auto reader = thunk_rva + 29 + static_cast<std::intptr_t>(displacement(code, 25));
    const auto& expected = define.kind == DefineKind::int32 ? readers.int32 : readers.fixed64;
    return expected.size && global == define.global_rva && reader == expected.rva;
}

bool defines_match(const unsigned char* base, const BuildAdapter& build) noexcept {
    const auto& readers = build.define_readers;
    if (!build.define_count || !readers.int32.size || !readers.fixed64.size ||
        !expected_code(base + readers.int32.rva, readers.int32.size, readers.int32.sha256) ||
        !expected_code(base + readers.fixed64.rva, readers.fixed64.size, readers.fixed64.sha256))
        return false;
    for (std::size_t i = 0; i < build.define_count; ++i) {
        const auto& define = build.defines[i];
        const auto* code = base + define.thunk.rva;
        if (define.thunk.size != 29 || !expected_code(code, define.thunk.size, define.thunk.sha256) ||
            !thunk_names_define(code, define.thunk.rva, define, readers))
            return false;
    }
    return true;
}

bool tune_define(const DefineTuning& define, void* global) noexcept {
    bool wrote = false;
    if (define.kind == DefineKind::int32) {
        auto expected = static_cast<std::int32_t>(define.vanilla);
        wrote = std::atomic_ref<std::int32_t>(*static_cast<std::int32_t*>(global))
                    .compare_exchange_strong(expected, static_cast<std::int32_t>(define.tuned));
    } else {
        auto expected = define.vanilla;
        wrote = std::atomic_ref<std::int64_t>(*static_cast<std::int64_t*>(global))
                    .compare_exchange_strong(expected, define.tuned);
    }
    if (wrote) writes.fetch_add(1, std::memory_order_relaxed);
    return wrote;
}

void configure_define_tuning(unsigned char* base, const DefineTuning* defines, std::size_t count) noexcept {
    image_base = base;
    table = defines;
    table_count = count;
}

std::size_t tune_loaded_defines() noexcept {
    std::size_t tuned = 0;
    for (std::size_t i = 0; image_base && i < table_count; ++i)
        tuned += tune_define(table[i], image_base + table[i].global_rva);
    return tuned;
}

std::size_t restore_tuned_defines() noexcept {
    std::size_t restored = 0;
    for (std::size_t i = 0; image_base && i < table_count; ++i) {
        DefineTuning back = table[i];
        back.vanilla = table[i].tuned;
        back.tuned = table[i].vanilla;
        if (tune_define(back, image_base + table[i].global_rva)) {
            writes.fetch_sub(1, std::memory_order_relaxed);  // a restore is not a tuning write
            ++restored;
        }
    }
    return restored;
}

std::size_t tuned_define_writes() noexcept { return writes.load(std::memory_order_relaxed); }

std::uintptr_t int32_reader_entry(void* reader, const char* section, const char* key, void* destination) {
    const auto result = original_int32_reader(reader, section, key, destination);
    tune_destination(DefineKind::int32, destination);
    return result;
}

std::uintptr_t fixed64_reader_entry(void* reader, const char* section, const char* key, void* destination) {
    const auto result = original_fixed64_reader(reader, section, key, destination);
    tune_destination(DefineKind::fixed64, destination);
    return result;
}
}

// The activity summary (feature_activity.hpp): how many reviewed defines hold their tuned value now, how many do not
// (the engine has not read them yet, or a later read was not tuned), and the tuning writes made.
namespace smt {
namespace {
void read_define_activity(std::uint64_t (&t)[activity_slots]) noexcept {
    for (std::size_t i = 0; image_base && i < table_count; ++i) {
        void* global = image_base + table[i].global_rva;
        const std::int64_t now = table[i].kind == DefineKind::int32
                                     ? std::atomic_ref<std::int32_t>(*static_cast<std::int32_t*>(global)).load(std::memory_order_relaxed)
                                     : std::atomic_ref<std::int64_t>(*static_cast<std::int64_t*>(global)).load(std::memory_order_relaxed);
        ++t[now == table[i].tuned ? 0 : 1];
    }
    t[2] = tuned_define_writes();
}
ActivityCounter define_activity{"define_tuning", define_tuning,
                                {{activity_in_place, "defines at their tuned value"},
                                 {activity_missing, "defines not tuned"},
                                 {activity_other, "tuning writes"}},
                                &read_define_activity};
}
}
