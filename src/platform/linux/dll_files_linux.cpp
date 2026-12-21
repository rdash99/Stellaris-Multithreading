#include "dll_files.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace smt {
namespace {
bool settings_ignored = false;

bool library_folder(char (&folder)[4096], std::size_t& length) noexcept {
    Dl_info info{};
    if (!dladdr(reinterpret_cast<const void*>(&library_folder), &info) || !info.dli_fname) return false;
    const std::size_t full = std::strlen(info.dli_fname);
    if (full >= sizeof folder) return false;
    std::memcpy(folder, info.dli_fname, full + 1);
    char* slash = std::strrchr(folder, '/');
    if (!slash) return false;
    length = static_cast<std::size_t>(slash - folder) + 1;
    folder[length] = 0;
    return true;
}

bool beside_library(const wchar_t* file_name, char (&path)[4096]) noexcept {
    std::size_t length = 0;
    if (!file_name || !library_folder(path, length)) return false;
    std::mbstate_t state{};
    const wchar_t* cursor = file_name;
    const std::size_t name_length = std::wcsrtombs(path + length, &cursor, sizeof path - length, &state);
    return name_length != static_cast<std::size_t>(-1) && !cursor && length + name_length < sizeof path;
}

bool write_all(int file, const char* data, std::size_t size) noexcept {
    while (size) {
        const ssize_t wrote = ::write(file, data, size);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) return false;
        data += wrote;
        size -= static_cast<std::size_t>(wrote);
    }
    return true;
}

bool read_whole(const char* path, std::string& text, std::size_t limit) noexcept {
    const int file = ::open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) return false;
    struct stat facts{};
    bool ok = ::fstat(file, &facts) == 0 && static_cast<unsigned long long>(facts.st_size) < limit;
    if (ok) {
        try {
            text.assign(static_cast<std::size_t>(facts.st_size), '\0');
        } catch (...) {
            ok = false;
        }
    }
    for (std::size_t held = 0; ok && held < text.size();) {
        const ssize_t got = ::read(file, text.data() + held, text.size() - held);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) ok = false;
        else held += static_cast<std::size_t>(got);
    }
    ::close(file);
    return ok;
}
}

bool dll_file_path(const wchar_t* file_name, wchar_t (&path)[260]) noexcept {
    char narrow[4096];
    if (!beside_library(file_name, narrow)) return false;
    std::mbstate_t state{};
    const char* cursor = narrow;
    const std::size_t length = std::mbsrtowcs(path, &cursor, 260, &state);
    return length != static_cast<std::size_t>(-1) && !cursor && length < 260;
}

void append_dll_log(const char* line) noexcept { append_dll_file_line(L"stellaris_mt.log", line); }

void append_dll_file_line(const wchar_t* file_name, const char* line) noexcept {
    char path[4096];
    if (!line || !beside_library(file_name, path)) return;
    const int file = ::open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (file < 0) return;
    const std::size_t length = std::strlen(line);
    char small[1024];
    if (length < sizeof small) {
        std::memcpy(small, line, length);
        small[length] = '\n';
        write_all(file, small, length + 1);
    } else if (write_all(file, line, length)) {
        write_all(file, "\n", 1);
    }
    ::close(file);
}

bool read_dll_settings(std::string& text) noexcept {
    if (settings_ignored) return false;
    return read_dll_file(L"stellaris_mt.ini", text, 65536);
}

void ignore_dll_settings() noexcept { settings_ignored = true; }

bool read_dll_file(const wchar_t* file_name, std::string& text, std::size_t limit) noexcept {
    char path[4096];
    return beside_library(file_name, path) && read_whole(path, text, limit);
}

bool replace_dll_file(const wchar_t* file_name, const std::string& text) noexcept {
    char path[4096], staging[4096];
    if (!beside_library(file_name, path)) return false;
    if (std::snprintf(staging, sizeof staging, "%s.new", path) >= static_cast<int>(sizeof staging)) return false;
    const int file = ::open(staging, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (file < 0) return false;
    const bool written = write_all(file, text.data(), text.size());
    ::close(file);
    if (!written || ::rename(staging, path) != 0) {
        ::unlink(staging);
        return false;
    }
    return true;
}

bool rotate_dll_file(const wchar_t* file_name, const wchar_t* previous, unsigned long long limit) noexcept {
    char path[4096], older[4096];
    if (!beside_library(file_name, path) || !beside_library(previous, older)) return false;
    struct stat facts{};
    if (::stat(path, &facts) != 0 || static_cast<unsigned long long>(facts.st_size) < limit) return false;
    return ::rename(path, older) == 0;
}
}
