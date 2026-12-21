#pragma once
#if defined(_WIN32)
#include <windows.h>
#endif
#include <cstddef>
#include "build_adapter.hpp"

namespace smt {
bool sha256_memory(const void* data, std::size_t size, char (&hex)[65]) noexcept;
bool sha256_file(const wchar_t* path, char (&hex)[65]) noexcept;
// The adapter for the running executable when its hash and PE identity match one exactly, else nullptr.
const BuildAdapter* supported_host() noexcept;
// The running executable's SHA-256 (64 lowercase hex digits), known build or not, as supported_host took it; empty when
// the file could not be read.
const char* host_sha256() noexcept;
bool expected_code(const void* address, std::size_t size, const char* digest) noexcept;
// True when [address, address + size) lies in one committed, executable, readable region (what expected_code reads).
bool executable_range(const void* address, std::size_t size) noexcept;
// Where a failing check or write notes itself for the start-up report (start_report.hpp): what it was doing, the
// address and why. The report sets it while a start runs; null (the default, and in most tests) notes nothing.
using FailureNote = void (*)(const char* what, const void* address, const char* reason) noexcept;
extern FailureNote failure_note;
inline void note_failure(const char* what, const void* address, const char* reason) noexcept {
    if (failure_note) failure_note(what, address, reason);
}
}
