#include "build_guard.hpp"
#include "platform/linux/host_image.hpp"
#include "platform/linux/sha256.hpp"
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <elf.h>

namespace smt {
namespace {
char host_hex[65] = {};

bool narrow_path(const wchar_t* wide, char (&path)[4096]) noexcept {
    std::mbstate_t state{};
    const wchar_t* cursor = wide;
    const std::size_t length = std::wcsrtombs(path, &cursor, sizeof path, &state);
    return length != static_cast<std::size_t>(-1) && length < sizeof path && !cursor;
}

bool matches_identity(const BuildAdapter& build) noexcept {
    const platform::HostImage& image = platform::host_image();
    if (!image.base) return false;
    Elf64_Ehdr header;
    std::memcpy(&header, image.base, sizeof header);
    return std::memcmp(header.e_ident, ELFMAG, SELFMAG) == 0 && header.e_ident[EI_CLASS] == ELFCLASS64 &&
           header.e_ident[EI_DATA] == ELFDATA2LSB && header.e_type == ET_DYN && header.e_machine == EM_X86_64 &&
           image.span == build.image_size && build.image_timestamp == 0;
}

const BuildAdapter* look_up_host() noexcept {
    char path[4096];
    if (!platform::executable_path(path)) return nullptr;
    char hex[65];
    if (!platform::sha256_path(path, hex)) return nullptr;
    std::memcpy(host_hex, hex, sizeof host_hex);
    const BuildAdapter* build = find_build(hex);
    return build && matches_identity(*build) ? build : nullptr;
}
}

bool sha256_memory(const void* data, std::size_t size, char (&hex)[65]) noexcept {
    platform::sha256_hex(data, size, hex);
    return true;
}

bool sha256_file(const wchar_t* path, char (&hex)[65]) noexcept {
    char narrow[4096];
    return path && narrow_path(path, narrow) && platform::sha256_path(narrow, hex);
}

const BuildAdapter* supported_host() noexcept {
    static const BuildAdapter* const host = look_up_host();
    return host;
}

const char* host_sha256() noexcept {
    supported_host();
    return host_hex;
}

bool executable_range(const void* address, std::size_t size) noexcept {
    const auto begin = reinterpret_cast<std::uintptr_t>(address);
    if (size > UINTPTR_MAX - begin) return false;
    const std::uintptr_t end = begin + size;
    std::uintptr_t checked = begin;
    do {
        platform::MappedRegion region;
        if (!platform::region_containing(reinterpret_cast<const void*>(checked), region) || !region.readable ||
            !region.executable)
            return false;
        checked = region.end;
    } while (checked < end);
    return true;
}

FailureNote failure_note = nullptr;

bool expected_code(const void* address, std::size_t size, const char* digest) noexcept {
    if (!executable_range(address, size)) {
        note_failure("reviewed code", address, "it is not executable memory of the reviewed size");
        return false;
    }
    char hex[65];
    if (sha256_memory(address, size, hex) && std::strcmp(hex, digest) == 0) return true;
    note_failure("reviewed code", address,
                 "its bytes differ from the reviewed ones (a game update, or a feature wrote into it before this check)");
    return false;
}
}
