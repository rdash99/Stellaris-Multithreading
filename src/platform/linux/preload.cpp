#include "dll_files.hpp"
#include "build_guard.hpp"
#include "feature_names.hpp"
#include "platform/linux/host_image.hpp"
#include "platform/linux/linux_start.hpp"
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <string>
#include <unistd.h>

#ifndef SMT_VERSION
#error "SMT_VERSION must be defined by the build (the VERSION file)"
#endif
#define SMT_STRINGIZE_TEXT(x) #x
#define SMT_STRINGIZE(x) SMT_STRINGIZE_TEXT(x)

namespace smt::platform {
namespace {
constexpr char game_file_name[] = "stellaris";
constexpr char features_variable[] = "STELLARIS_MT_FEATURES";
constexpr const char* mod_version = SMT_STRINGIZE(SMT_VERSION);

bool running_in_game(char (&path)[4096]) noexcept {
    return executable_path(path) && std::strcmp(path_file_name(path), game_file_name) == 0;
}

void read_game_version(const char* executable, char (&version)[96]) noexcept {
    version[0] = 0;
    char settings[4096];
    const std::size_t folder = static_cast<std::size_t>(path_file_name(executable) - executable);
    if (std::snprintf(settings, sizeof settings, "%.*slauncher-settings.json", static_cast<int>(folder), executable) >=
        static_cast<int>(sizeof settings))
        return;
    const int file = ::open(settings, O_RDONLY | O_CLOEXEC);
    if (file < 0) return;
    char text[8192];
    std::size_t held = 0;
    for (ssize_t got; held < sizeof text - 1 && (got = ::read(file, text + held, sizeof text - 1 - held)) != 0;) {
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) break;
        held += static_cast<std::size_t>(got);
    }
    ::close(file);
    text[held] = 0;
    const char* key = std::strstr(text, "\"version\"");
    const char* open = key ? std::strchr(key + 9, '"') : nullptr;
    const char* close = open ? std::strchr(open + 1, '"') : nullptr;
    if (close) std::snprintf(version, sizeof version, "%.*s", static_cast<int>(close - open - 1), open + 1);
}

void local_time_text(char (&when)[32]) noexcept {
    const std::time_t now = std::time(nullptr);
    std::tm parts{};
    if (!localtime_r(&now, &parts) || !std::strftime(when, sizeof when, "%Y-%m-%d %H:%M", &parts)) when[0] = 0;
}

void append_line(std::string& out, const char* format, ...) noexcept __attribute__((format(printf, 2, 3)));
void append_line(std::string& out, const char* format, ...) noexcept {
    char text[600];
    va_list arguments;
    va_start(arguments, format);
    const int length = std::vsnprintf(text, sizeof text, format, arguments);
    va_end(arguments);
    try {
        if (length > 0) out.append(text, static_cast<std::size_t>(length) < sizeof text ? static_cast<std::size_t>(length) : sizeof text - 1);
        out += '\n';
    } catch (...) {
    }
}

std::string start_report_text(const LinuxStartResult& result, StartChoice choice, const char* game_version,
                              const char* when) noexcept {
    std::string out;
    append_line(out, "Stellaris Multithreading %s (%s, Linux): start report, %s", mod_version,
                choice == StartChoice::stable ? "stable" : "named features", when);
    append_line(out, "Game:     Stellaris %s", game_version[0] ? game_version : "(version not found in launcher-settings.json)");
    append_line(out, "          stellaris SHA-256 %s", host_sha256()[0] ? host_sha256() : "(not read)");
    if (result.build)
        append_line(out, "          supported: build %s (%s)", result.build->id, result.build->game_label);
    else
        append_line(out, "          not supported yet: no release covers this game build");
    append_line(out, "Mod:      libstellaris_mt.so %s", mod_version);
    if (result.status == ok)
        append_line(out, "Start:    ok");
    else
        append_line(out, "Start:    %s: %s", status_text(result.status), result.reason);
    std::size_t rows = 0;
    for (const FeatureName& entry : feature_names) rows += static_cast<bool>(result.requested & entry.bit);
    append_line(out, "%s", "");
    append_line(out, "Features (%zu):", rows);
    for (const FeatureName& entry : feature_names) {
        if (!(result.requested & entry.bit)) continue;
        const bool on = static_cast<bool>(result.started & entry.bit);
        append_line(out, "  %s  %-34.*s %s", on ? "ON " : "off", static_cast<int>(entry.name.size()), entry.name.data(),
                    on ? "located (manifest), injected" : "not injected");
    }
    return out;
}

void start_stellaris_mt() noexcept {
    char executable[4096];
    if (!running_in_game(executable)) return;
    const char* named = std::getenv(features_variable);
    const StartChoice choice = named && named[0] ? StartChoice::named : StartChoice::stable;
    char when[32];
    local_time_text(when);
    char line[4200];
    std::snprintf(line, sizeof line, "Stellaris Multithreading %s (Linux) starting in %s, %s", mod_version, executable, when);
    append_dll_log(line);
    const LinuxStartResult result = start_in_game(choice, named);
    if (result.status == ok)
        std::snprintf(line, sizeof line, "start: ok, build %s", result.build->id);
    else
        std::snprintf(line, sizeof line, "start: %s: %s; no feature was started", status_text(result.status), result.reason);
    append_dll_log(line);
    char game_version[96];
    read_game_version(executable, game_version);
    replace_dll_file(L"stellaris_mt_start.txt", start_report_text(result, choice, game_version, when));
}
}
}

__attribute__((constructor)) static void stellaris_mt_preload() noexcept { smt::platform::start_stellaris_mt(); }
