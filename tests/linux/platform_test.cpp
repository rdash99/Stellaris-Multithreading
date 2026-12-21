#include "build_guard.hpp"
#include "dll_files.hpp"
#include "platform/linux/host_image.hpp"
#include "platform/linux/linux_start.hpp"
#include "platform/linux/sha256.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <elf.h>
#include <string>
#include <unistd.h>

namespace {
int failures = 0;

void expect(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

std::string hex_of(const void* bytes, std::size_t size) {
    char hex[65];
    smt::platform::sha256_hex(bytes, size, hex);
    return hex;
}

void sha256_vectors() {
    expect(hex_of("", 0) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "sha256 of nothing");
    expect(hex_of("abc", 3) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256 of abc");
    const char* two_blocks = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    expect(hex_of(two_blocks, std::strlen(two_blocks)) ==
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
           "sha256 of the two-block vector");
    std::string million(1000000, 'a');
    expect(hex_of(million.data(), million.size()) ==
               "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
           "sha256 of a million a");
    smt::platform::Sha256 pieces;
    for (std::size_t at = 0; at < million.size(); at += 997)
        pieces.add(million.data() + at, at + 997 < million.size() ? 997 : million.size() - at);
    char hex[65];
    pieces.finish_hex(hex);
    expect(std::string(hex) == hex_of(million.data(), million.size()), "sha256 fed in uneven pieces");
}

void own_image() {
    const smt::platform::HostImage& image = smt::platform::host_image();
    Elf64_Ehdr header{};
    if (image.base) std::memcpy(&header, image.base, sizeof header);
    expect(image.base && std::memcmp(header.e_ident, ELFMAG, SELFMAG) == 0, "the main program's ELF header is at its base");
    expect(image.span > 0, "the main program spans its loaded segments");
    char path[4096];
    expect(smt::platform::executable_path(path) && std::strcmp(smt::platform::path_file_name(path), "platform_test") == 0,
           "the executable path names this test");
    expect(smt::executable_range(reinterpret_cast<const void*>(&own_image), 16), "own code is executable");
    int local = 0;
    expect(!smt::executable_range(&local, sizeof local), "the stack is not executable");
    smt::platform::MappedRegion region;
    expect(smt::platform::region_containing(&local, region) && region.readable && region.writable, "the stack is mapped rw");
    expect(!smt::platform::region_containing(reinterpret_cast<const void*>(16), region), "page zero is not mapped");
}

void code_checks() {
    const auto* code = reinterpret_cast<const unsigned char*>(&code_checks);
    char hex[65];
    smt::sha256_memory(code, 8, hex);
    expect(smt::expected_code(code, 8, hex), "expected_code accepts the right digest");
    expect(!smt::expected_code(code, 8, "0000000000000000000000000000000000000000000000000000000000000000"),
           "expected_code refuses the wrong digest");
}

void feature_lists() {
    smt::FeatureSet set;
    char unknown[64];
    expect(smt::platform::parse_feature_list("engine_task_threads", set, unknown) &&
               set == smt::FeatureSet{smt::Feature2::engine_task_threads},
           "one named feature");
    expect(smt::platform::parse_feature_list(" engine_task_threads, render_cap ", set, unknown) &&
               set == (smt::FeatureSet{smt::Feature2::engine_task_threads} | smt::FeatureSet{smt::render_cap}),
           "two named features with spaces");
    expect(!smt::platform::parse_feature_list("engine_task_threads,not_a_feature", set, unknown) &&
               std::strcmp(unknown, "not_a_feature") == 0,
           "an unknown name is refused and named");
}

void files_beside_library() {
    wchar_t wide[260];
    expect(smt::dll_file_path(L"platform_test_file.txt", wide), "a path beside the library fits");
    std::string text;
    expect(smt::replace_dll_file(L"platform_test_file.txt", "first\n"), "replace writes a file");
    expect(smt::read_dll_file(L"platform_test_file.txt", text, 100) && text == "first\n", "read gives it back");
    smt::append_dll_file_line(L"platform_test_file.txt", "second");
    expect(smt::read_dll_file(L"platform_test_file.txt", text, 100) && text == "first\nsecond\n", "append adds a line");
    expect(!smt::read_dll_file(L"platform_test_file.txt", text, 5), "read refuses a file at its limit");
    expect(smt::rotate_dll_file(L"platform_test_file.txt", L"platform_test_file.old", 4), "rotate moves a full file");
    expect(smt::read_dll_file(L"platform_test_file.old", text, 100) && text == "first\nsecond\n", "the old file kept it");
    expect(!smt::read_dll_file(L"platform_test_file.txt", text, 100), "the log starts empty");
    smt::ignore_dll_settings();
    expect(!smt::read_dll_settings(text), "settings are ignored after ignore_dll_settings");
    char narrow[4096];
    std::wcstombs(narrow, wide, sizeof narrow);
    ::unlink(narrow);
    std::strcpy(std::strrchr(narrow, '/') + 1, "platform_test_file.old");
    ::unlink(narrow);
}
}

int main() {
    sha256_vectors();
    own_image();
    code_checks();
    feature_lists();
    files_beside_library();
    std::printf("%s\n", failures ? "platform_test: FAILED" : "platform_test: all passed");
    return failures ? 1 : 0;
}
