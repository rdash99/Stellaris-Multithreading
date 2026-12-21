#include "MinHook.h"
#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "define_tuning.hpp"
#include "engine_task_threads.hpp"
#include "multiplayer_latch.hpp"
#include "render_cap.hpp"
#include "platform/linux/linux_start.hpp"
#include "platform/linux/sha256.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>
#include <vector>

namespace {
int failures = 0;

void expect(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

struct MappedImage {
    unsigned char* base = nullptr;
    std::size_t span = 0;
};

bool read_file(const char* path, std::vector<unsigned char>& bytes) {
    const int file = ::open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) return false;
    struct stat facts{};
    if (::fstat(file, &facts) != 0) { ::close(file); return false; }
    bytes.resize(static_cast<std::size_t>(facts.st_size));
    std::size_t held = 0;
    while (held < bytes.size()) {
        const ssize_t got = ::read(file, bytes.data() + held, bytes.size() - held);
        if (got <= 0) break;
        held += static_cast<std::size_t>(got);
    }
    ::close(file);
    return held == bytes.size();
}

int protection_of(std::uint32_t flags) {
    return ((flags & PF_R) ? PROT_READ : 0) | ((flags & PF_W) ? PROT_WRITE : 0) | ((flags & PF_X) ? PROT_EXEC : 0);
}

bool map_image(const std::vector<unsigned char>& file, MappedImage& image) {
    Elf64_Ehdr header;
    std::memcpy(&header, file.data(), sizeof header);
    std::vector<Elf64_Phdr> loads;
    for (unsigned i = 0; i < header.e_phnum; ++i) {
        Elf64_Phdr segment;
        std::memcpy(&segment, file.data() + header.e_phoff + i * header.e_phentsize, sizeof segment);
        if (segment.p_type == PT_LOAD) loads.push_back(segment);
    }
    for (const Elf64_Phdr& segment : loads)
        image.span = std::max<std::size_t>(image.span, segment.p_vaddr + segment.p_memsz);
    void* reserved = ::mmap(nullptr, image.span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (reserved == MAP_FAILED) return false;
    image.base = static_cast<unsigned char*>(reserved);
    const std::uintptr_t page = static_cast<std::uintptr_t>(::sysconf(_SC_PAGESIZE));
    for (const Elf64_Phdr& segment : loads) {
        const std::uintptr_t first = segment.p_vaddr & ~(page - 1);
        const std::uintptr_t last = (segment.p_vaddr + segment.p_memsz + page - 1) & ~(page - 1);
        if (::mprotect(image.base + first, last - first, PROT_READ | PROT_WRITE) != 0) return false;
        std::memcpy(image.base + segment.p_vaddr, file.data() + segment.p_offset, segment.p_filesz);
    }
    for (const Elf64_Phdr& segment : loads) {
        const std::uintptr_t first = segment.p_vaddr & ~(page - 1);
        const std::uintptr_t last = (segment.p_vaddr + segment.p_memsz + page - 1) & ~(page - 1);
        if (::mprotect(image.base + first, last - first, protection_of(segment.p_flags)) != 0) return false;
    }
    return true;
}

std::string routine_hash(const unsigned char* base, const smt::Routine& routine) {
    char hex[65];
    smt::platform::sha256_hex(base + routine.rva, routine.size, hex);
    return hex;
}

std::string executable_code_hash(const std::vector<unsigned char>& file, const unsigned char* base) {
    Elf64_Ehdr header;
    std::memcpy(&header, file.data(), sizeof header);
    std::string hashes;
    for (unsigned i = 0; i < header.e_phnum; ++i) {
        Elf64_Phdr segment;
        std::memcpy(&segment, file.data() + header.e_phoff + i * header.e_phentsize, sizeof segment);
        if (segment.p_type != PT_LOAD || !(segment.p_flags & PF_X)) continue;
        char hex[65];
        smt::platform::sha256_hex(base + segment.p_vaddr, segment.p_memsz, hex);
        hashes += hex;
    }
    return hashes;
}

bool holds(const unsigned char* at, const std::uint8_t* bytes, std::size_t length) {
    return std::memcmp(at, bytes, length) == 0;
}

void sleep_milliseconds(long milliseconds) {
    timespec remaining{milliseconds / 1000, milliseconds % 1000 * 1000000L};
    while (::nanosleep(&remaining, &remaining) != 0) {}
}

struct SessionStub {
    std::vector<unsigned char> object;
    unsigned char** global;
    std::size_t flag_offset;

    SessionStub(unsigned char* base, const smt::MultiplayerGuard& guard)
        : object(guard.flag_offset + 1), global(reinterpret_cast<unsigned char**>(base + guard.global_rva)),
          flag_offset(guard.flag_offset) {}
    void open(bool multiplayer) {
        object[flag_offset] = multiplayer;
        __atomic_store_n(global, object.data(), __ATOMIC_SEQ_CST);
    }
    void close() { __atomic_store_n(global, nullptr, __ATOMIC_SEQ_CST); }
};
}

int main(int argument_count, char** arguments) {
    if (argument_count != 3) {
        std::fprintf(stderr, "usage: start_image_test <linux stellaris> <build-id>\n");
        return 2;
    }
    const smt::BuildAdapter* build = smt::find_build_id(arguments[2]);
    expect(build != nullptr, "the build id names a Linux adapter");
    if (!build) return 1;
    std::vector<unsigned char> file;
    expect(read_file(arguments[1], file), "the executable was read");
    char hex[65];
    smt::platform::sha256_hex(file.data(), file.size(), hex);
    expect(std::strcmp(hex, build->executable_sha256) == 0, "the executable is the adapter's build");
    MappedImage image;
    expect(map_image(file, image), "the executable's segments were mapped");
    expect(image.span == build->image_size, "the mapped span is the adapter's image size");
    if (failures) return 1;

    const smt::EngineTaskThreadsLayout& pool = build->engine_task_threads;
    const std::string spawn_before = routine_hash(image.base, pool.spawn);
    unsigned char prologue[16];
    std::memcpy(prologue, image.base + pool.spawn.rva, sizeof prologue);
    expect(spawn_before == pool.spawn.sha256, "the spawn routine holds its reviewed bytes");

    const smt::FeatureSet threads{smt::Feature2::engine_task_threads};
    const smt::FeatureSet unported{smt::resource_scale};
    const smt::platform::LinuxStartResult refused = smt::platform::start_features(image.base, *build, threads | unported);
    expect(refused.status == smt::unavailable_feature && !refused.started, "a feature not ported to Linux refuses the start");
    expect(routine_hash(image.base, pool.spawn) == spawn_before, "a refused start leaves the code as it was");

    const smt::platform::LinuxStartResult started = smt::platform::start_features(image.base, *build, threads);
    if (started.status != smt::ok) std::printf("start: %s\n", started.reason);
    expect(started.status == smt::ok && started.started == threads, "engine_task_threads starts on the mapped image");
    expect(image.base[pool.spawn.rva] == 0xe9, "the spawn routine now begins with a jump");
    expect(smt::original_engine_spawn != nullptr, "the trampoline to the engine's spawn routine is set");
    const auto* trampoline = reinterpret_cast<const unsigned char*>(smt::original_engine_spawn);
    expect(trampoline && std::memcmp(trampoline, prologue, 4) == 0, "the trampoline begins with the engine's own prologue");

    expect(MH_DisableHook(MH_ALL_HOOKS) == MH_OK, "the hook is disabled");
    expect(routine_hash(image.base, pool.spawn) == spawn_before, "disabling restores the reviewed bytes");
    expect(MH_Uninitialize() == MH_OK, "the hook engine stops");

    const smt::platform::LinuxStartResult again = smt::platform::start_features(image.base, *build, threads);
    expect(again.status == smt::ok, "a second start after a clean stop works");
    MH_Uninitialize();
    expect(routine_hash(image.base, pool.spawn) == spawn_before, "stopping removes the hook");

    const smt::DefineReaders& readers = build->define_readers;
    const std::string int32_before = routine_hash(image.base, readers.int32);
    const std::string fixed64_before = routine_hash(image.base, readers.fixed64);
    expect(int32_before == readers.int32.sha256 && fixed64_before == readers.fixed64.sha256,
           "both define readers hold their reviewed bytes");
    const smt::RenderCapLayout& frames = build->render_cap;
    const std::string frame_before = routine_hash(image.base, frames.render_frame);
    const std::string micro_before = routine_hash(image.base, frames.micro_update);
    const smt::FeatureSet both = threads | smt::FeatureSet{smt::define_tuning} | smt::FeatureSet{smt::render_cap} |
                                 smt::FeatureSet{smt::flag_simd} | smt::FeatureSet{smt::fleet_parallel_grain} |
                                 smt::FeatureSet{smt::mega_afford_cache} | smt::FeatureSet{smt::tick_batch} |
                                 smt::FeatureSet{smt::Feature2::numeric_resource_amount};
    expect(both == smt::platform::linux_ported_features, "the combined start covers every ported feature");
    const std::string code_before = executable_code_hash(file, image.base);
    const std::string evaluator_before = routine_hash(image.base, build->flag_scan.has_flag);
    const smt::platform::LinuxStartResult together = smt::platform::start_features(image.base, *build, both);
    if (together.status != smt::ok) std::printf("start: %s\n", together.reason);
    expect(together.status == smt::ok && together.started == both, "every ported feature starts together");
    expect(image.base[readers.int32.rva] == 0xe9 && image.base[readers.fixed64.rva] == 0xe9 &&
               image.base[pool.spawn.rva] == 0xe9,
           "all three routines begin with a jump");
    expect(smt::original_int32_reader && smt::original_fixed64_reader, "both reader trampolines are set");
    expect(image.base[frames.render_frame.rva] == 0xe9 && image.base[frames.micro_update.rva] == 0xe9 &&
               smt::original_render_frame && smt::original_micro_update,
           "RenderFrame and the micro update are hooked");
    expect(image.base[build->flag_scan.has_flag.rva] == 0xe9, "the flag trigger's evaluator is hooked");
    expect(image.base[build->mega_afford_cache.can_afford.rva] == 0xe9 &&
               image.base[build->mega_afford_cache.find_best.rva] == 0xe9,
           "the megastructure search and its affordability check are hooked");
    expect(image.base[build->tick_batch.check_tick.rva] == 0xe9, "the tick check is hooked");
    const smt::NumericFixesLayout& numeric = build->numeric_fixes;
    const auto grain = std::find_if(build->code_patches, build->code_patches + build->code_patch_count,
                                    [](const smt::CodePatch& patch) { return patch.feature == smt::fleet_parallel_grain; });
    expect(grain != build->code_patches + build->code_patch_count &&
               holds(image.base + grain->site, grain->patched, grain->length),
           "the parallel ship update holds its patch");
    expect(holds(image.base + numeric.sites[0], numeric.patched[0], numeric.lengths[0]) &&
               holds(image.base + numeric.sites[1], numeric.patched[1], numeric.lengths[1]),
           "AddResource holds both patches");
    expect(smt::platform::shut_down_features(), "every feature shuts down");
    expect(executable_code_hash(file, image.base) == code_before, "the shutdown puts back every byte of the engine's code");
    expect(smt::platform::shut_down_features(), "a second shutdown has nothing to do and succeeds");
    MH_Uninitialize();
    expect(routine_hash(image.base, build->flag_scan.has_flag) == evaluator_before,
           "stopping restores the flag trigger's evaluator");
    expect(routine_hash(image.base, frames.render_frame) == frame_before &&
               routine_hash(image.base, frames.micro_update) == micro_before,
           "stopping restores RenderFrame and the micro update");
    expect(routine_hash(image.base, readers.int32) == int32_before &&
               routine_hash(image.base, readers.fixed64) == fixed64_before &&
               routine_hash(image.base, pool.spawn) == spawn_before,
           "stopping restores all three routines");

    SessionStub session(image.base, build->multiplayer);
    session.open(true);
    const smt::platform::LinuxStartResult in_multiplayer = smt::platform::start_features(image.base, *build, both);
    expect(in_multiplayer.status == smt::multiplayer_session && !in_multiplayer.started,
           "a multiplayer session refuses the start");
    expect(executable_code_hash(file, image.base) == code_before, "the refused start leaves the engine's code as it was");
    session.close();

    smt::BuildAdapter unguarded = *build;
    unguarded.multiplayer = {};
    expect(smt::platform::start_features(image.base, unguarded, threads).status == smt::modified_code,
           "a build without the multiplayer test refuses every feature");

    const smt::platform::LinuxStartResult watched = smt::platform::start_features(image.base, *build, both);
    expect(watched.status == smt::ok && smt::platform::watch_for_multiplayer(), "every feature starts under the watcher");
    session.open(false);
    sleep_milliseconds(5 * smt::latch_poll_milliseconds);
    expect(smt::multiplayer_latch_shutdowns() == 0 && executable_code_hash(file, image.base) != code_before,
           "a single-player session keeps the features on");
    session.open(true);
    for (int waited = 0; waited < 5000 && smt::multiplayer_latch_shutdowns() == 0; waited += 10) sleep_milliseconds(10);
    expect(smt::multiplayer_latch_shutdowns() == 1, "opening a multiplayer session shuts the features down");
    expect(executable_code_hash(file, image.base) == code_before,
           "the multiplayer session runs the engine's own code, byte for byte");

    std::printf("%s\n", failures ? "start_image_test: FAILED" : "start_image_test: all passed");
    return failures ? 1 : 0;
}
