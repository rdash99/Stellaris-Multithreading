#include "platform/linux/code_write.hpp"
#include "platform/linux/proc_maps.hpp"
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace smt::platform {
namespace {
constexpr std::size_t most_pages_per_write = 4;

struct PageProtection {
    std::uintptr_t page = 0;
    int original = 0;
    bool changed = false;
};

struct PageSpan {
    PageProtection pages[most_pages_per_write];
    std::size_t count = 0;
};

bool collect_page_protections(std::uintptr_t first, std::uintptr_t last, PageSpan& span) noexcept {
    const std::uintptr_t page_size = memory_page_size();
    for (std::uintptr_t page = first & ~(page_size - 1); page <= last; page += page_size) {
        if (span.count == most_pages_per_write) return false;
        MemoryMapping mapping;
        if (!find_memory_mapping(page, mapping)) return false;
        span.pages[span.count++] = {page, mapping.protection, false};
    }
    return true;
}

void restore_page_protections(PageSpan& span) noexcept {
    const std::uintptr_t page_size = memory_page_size();
    for (std::size_t index = 0; index < span.count; ++index) {
        PageProtection& page = span.pages[index];
        if (!page.changed) continue;
        ::mprotect(reinterpret_cast<void*>(page.page), page_size, page.original);
        page.changed = false;
    }
}

bool make_pages_writable(PageSpan& span) noexcept {
    const std::uintptr_t page_size = memory_page_size();
    for (std::size_t index = 0; index < span.count; ++index) {
        PageProtection& page = span.pages[index];
        if (page.original & PROT_WRITE) continue;
        if (::mprotect(reinterpret_cast<void*>(page.page), page_size, page.original | PROT_WRITE | PROT_READ) != 0) {
            restore_page_protections(span);
            return false;
        }
        page.changed = true;
    }
    return true;
}

bool write_through_process_memory(void* destination, const void* bytes, std::size_t size) noexcept {
    const int descriptor = ::open("/proc/self/mem", O_RDWR | O_CLOEXEC);
    if (descriptor < 0) return false;
    std::size_t done = 0;
    while (done < size) {
        const ssize_t wrote = ::pwrite(descriptor, static_cast<const unsigned char*>(bytes) + done, size - done,
                                       static_cast<off_t>(reinterpret_cast<std::uintptr_t>(destination) + done));
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) break;
        done += static_cast<std::size_t>(wrote);
    }
    ::close(descriptor);
    return done == size;
}
}

CodeWriteResult write_code(void* destination, const void* bytes, std::size_t size) noexcept {
    CodeWriteResult result;
    if (size == 0) {
        result.written = true;
        return result;
    }
    const std::uintptr_t first = reinterpret_cast<std::uintptr_t>(destination);
    PageSpan span;
    if (!collect_page_protections(first, first + size - 1, span)) return result;
    if (make_pages_writable(span)) {
        std::memcpy(destination, bytes, size);
        restore_page_protections(span);
        __builtin___clear_cache(static_cast<char*>(destination), static_cast<char*>(destination) + size);
        result.written = true;
        return result;
    }
    result.method = CodeWriteMethod::process_memory_file;
    result.written = write_through_process_memory(destination, bytes, size);
    return result;
}
}
