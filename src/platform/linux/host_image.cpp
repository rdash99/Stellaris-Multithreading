#include "platform/linux/host_image.hpp"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <link.h>
#include <unistd.h>

namespace smt::platform {
namespace {
int take_main_program(dl_phdr_info* info, std::size_t, void* out) noexcept {
    if (info->dlpi_name && info->dlpi_name[0]) return 0;
    auto& image = *static_cast<HostImage*>(out);
    std::uintptr_t end = 0;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr)& header = info->dlpi_phdr[i];
        if (header.p_type == PT_LOAD && header.p_vaddr + header.p_memsz > end) end = header.p_vaddr + header.p_memsz;
    }
    image.base = reinterpret_cast<unsigned char*>(info->dlpi_addr);
    image.span = end;
    return 1;
}

HostImage find_host_image() noexcept {
    HostImage image;
    dl_iterate_phdr(&take_main_program, &image);
    return image;
}

bool parse_hex(const char*& cursor, const char* end, std::uintptr_t& value) noexcept {
    value = 0;
    const char* start = cursor;
    for (; cursor < end; ++cursor) {
        const char c = *cursor;
        unsigned digit;
        if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
        else break;
        value = value * 16 + digit;
    }
    return cursor != start;
}

bool parse_maps_line(const char* line, const char* end, MappedRegion& region) noexcept {
    const char* cursor = line;
    if (!parse_hex(cursor, end, region.begin) || cursor >= end || *cursor != '-') return false;
    ++cursor;
    if (!parse_hex(cursor, end, region.end) || end - cursor < 4 || *cursor != ' ') return false;
    ++cursor;
    region.readable = cursor[0] == 'r';
    region.writable = cursor[1] == 'w';
    region.executable = cursor[2] == 'x';
    return true;
}
}

const HostImage& host_image() noexcept {
    static const HostImage image = find_host_image();
    return image;
}

bool executable_path(char (&path)[4096]) noexcept {
    const ssize_t length = ::readlink("/proc/self/exe", path, sizeof path - 1);
    if (length <= 0) return false;
    path[length] = 0;
    return true;
}

const char* path_file_name(const char* path) noexcept {
    const char* name = path;
    for (const char* c = path; *c; ++c)
        if (*c == '/') name = c + 1;
    return name;
}

bool region_containing(const void* address, MappedRegion& region) noexcept {
    const auto target = reinterpret_cast<std::uintptr_t>(address);
    const int maps = ::open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (maps < 0) return false;
    char buffer[8192];
    std::size_t held = 0;
    bool found = false;
    for (;;) {
        const ssize_t got = ::read(maps, buffer + held, sizeof buffer - held);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        held += static_cast<std::size_t>(got);
        const char* line = buffer;
        const char* const end = buffer + held;
        for (const char* newline; (newline = static_cast<const char*>(std::memchr(line, '\n', end - line)));
             line = newline + 1) {
            MappedRegion candidate;
            if (parse_maps_line(line, newline, candidate) && candidate.begin <= target && target < candidate.end) {
                region = candidate;
                found = true;
                break;
            }
        }
        if (found) break;
        held = static_cast<std::size_t>(end - line);
        std::memmove(buffer, line, held);
        if (held == sizeof buffer) held = 0;
    }
    ::close(maps);
    return found;
}
}
