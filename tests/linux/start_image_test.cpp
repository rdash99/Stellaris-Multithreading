#include "MinHook.h"
#include "build_adapter.hpp"
#include "build_guard.hpp"
#include "define_tuning.hpp"
#include "engine_task_threads.hpp"
#include "render_cap.hpp"
#include "platform/linux/linux_start.hpp"
#include "platform/linux/sha256.hpp"
#include <cstdio>
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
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
                                 smt::FeatureSet{smt::flag_simd};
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

    std::printf("%s\n", failures ? "start_image_test: FAILED" : "start_image_test: all passed");
    return failures ? 1 : 0;
}
