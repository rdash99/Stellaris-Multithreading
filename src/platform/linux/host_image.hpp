#pragma once
#include <cstddef>
#include <cstdint>

namespace smt::platform {
struct HostImage {
    unsigned char* base = nullptr;
    std::size_t span = 0;
};
const HostImage& host_image() noexcept;

bool executable_path(char (&path)[4096]) noexcept;
const char* path_file_name(const char* path) noexcept;

struct MappedRegion {
    std::uintptr_t begin = 0, end = 0;
    bool readable = false, writable = false, executable = false;
};
bool region_containing(const void* address, MappedRegion& region) noexcept;
}
