#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace smt::test {
inline int failures = 0;

inline void expect(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    std::fflush(stdout);
    if (!ok) ++failures;
}

inline int finish(const char* suite) {
    std::printf("%s: %s (%d failed)\n", failures == 0 ? "PASS" : "FAIL", suite, failures);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

inline pid_t current_thread_id() { return static_cast<pid_t>(::syscall(SYS_gettid)); }

inline std::uintptr_t distance_between(std::uintptr_t a, std::uintptr_t b) { return a > b ? a - b : b - a; }

inline void* map_far_from(std::uintptr_t anchor, std::size_t size, std::uintptr_t least_distance) {
    constexpr std::uintptr_t hints[] = {0x200000000000, 0x300000000000, 0x100000000000, 0x400000000000,
                                        0x500000000000, 0x600000000000, 0x000100000000};
    for (std::uintptr_t hint : hints) {
        if (distance_between(hint, anchor) < least_distance) continue;
        void* placed = ::mmap(reinterpret_cast<void*>(hint), size, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (placed == MAP_FAILED) continue;
        if (reinterpret_cast<std::uintptr_t>(placed) == hint) return placed;
        ::munmap(placed, size);
    }
    return nullptr;
}

inline int protection_of(const void* address) {
    FILE* maps = std::fopen("/proc/self/maps", "r");
    if (!maps) return -1;
    char line[512];
    int protection = -1;
    const auto wanted = reinterpret_cast<std::uintptr_t>(address);
    while (protection < 0 && std::fgets(line, sizeof line, maps)) {
        unsigned long begin = 0, end = 0;
        char flags[5] = {};
        if (std::sscanf(line, "%lx-%lx %4s", &begin, &end, flags) != 3) continue;
        if (wanted < begin || wanted >= end) continue;
        protection = (flags[0] == 'r' ? PROT_READ : 0) | (flags[1] == 'w' ? PROT_WRITE : 0) |
                     (flags[2] == 'x' ? PROT_EXEC : 0);
    }
    std::fclose(maps);
    return protection;
}

struct ThreadSyscall {
    bool blocked = false;
    long number = -1;
    std::uintptr_t program_counter = 0;
};

inline ThreadSyscall thread_syscall(pid_t thread_id) {
    char path[64];
    std::snprintf(path, sizeof path, "/proc/self/task/%d/syscall", static_cast<int>(thread_id));
    FILE* file = std::fopen(path, "r");
    ThreadSyscall result;
    if (!file) return result;
    char text[512] = {};
    if (std::fgets(text, sizeof text, file)) {
        unsigned long values[9] = {};
        long number = -1;
        const int read = std::sscanf(text, "%ld %lx %lx %lx %lx %lx %lx %lx %lx", &number, &values[0], &values[1],
                                     &values[2], &values[3], &values[4], &values[5], &values[6], &values[7]);
        if (read == 9) {
            result.blocked = true;
            result.number = number;
            result.program_counter = values[7];
        }
    }
    std::fclose(file);
    return result;
}
}
