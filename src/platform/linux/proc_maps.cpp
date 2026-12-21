#include "platform/linux/proc_maps.hpp"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

namespace smt::platform {
namespace {
constexpr std::size_t read_chunk_size = 16384;

class MapsLineReader {
public:
    MapsLineReader() noexcept : descriptor_(::open("/proc/self/maps", O_RDONLY | O_CLOEXEC)) {}
    ~MapsLineReader() {
        if (descriptor_ >= 0) ::close(descriptor_);
    }
    MapsLineReader(const MapsLineReader&) = delete;
    MapsLineReader& operator=(const MapsLineReader&) = delete;

    bool opened() const noexcept { return descriptor_ >= 0; }

    const char* next_line(std::size_t& length, bool& failed) noexcept {
        failed = false;
        for (;;) {
            const char* newline = static_cast<const char*>(std::memchr(text_ + start_, '\n', filled_ - start_));
            if (newline) {
                const char* line = text_ + start_;
                length = static_cast<std::size_t>(newline - line);
                start_ += length + 1;
                return line;
            }
            if (start_ > 0) {
                std::memmove(text_, text_ + start_, filled_ - start_);
                filled_ -= start_;
                start_ = 0;
            }
            if (filled_ == sizeof text_) filled_ = 0;
            const ssize_t got = read_retrying(text_ + filled_, sizeof text_ - filled_);
            if (got < 0) {
                failed = true;
                return nullptr;
            }
            if (got == 0) {
                if (filled_ == 0) return nullptr;
                length = filled_;
                start_ = filled_;
                return text_;
            }
            filled_ += static_cast<std::size_t>(got);
        }
    }

private:
    ssize_t read_retrying(char* into, std::size_t capacity) noexcept {
        for (;;) {
            const ssize_t got = ::read(descriptor_, into, capacity);
            if (got >= 0 || errno != EINTR) return got;
        }
    }

    int descriptor_;
    char text_[read_chunk_size];
    std::size_t start_ = 0;
    std::size_t filled_ = 0;
};

bool parse_hex(const char*& cursor, const char* end, std::uintptr_t& value) noexcept {
    value = 0;
    const char* first = cursor;
    while (cursor < end) {
        const char digit = *cursor;
        unsigned nibble;
        if (digit >= '0' && digit <= '9') nibble = static_cast<unsigned>(digit - '0');
        else if (digit >= 'a' && digit <= 'f') nibble = static_cast<unsigned>(digit - 'a' + 10);
        else if (digit >= 'A' && digit <= 'F') nibble = static_cast<unsigned>(digit - 'A' + 10);
        else break;
        value = (value << 4) | nibble;
        ++cursor;
    }
    return cursor != first;
}

bool parse_mapping_line(const char* line, std::size_t length, MemoryMapping& mapping) noexcept {
    const char* cursor = line;
    const char* end = line + length;
    if (!parse_hex(cursor, end, mapping.begin) || cursor >= end || *cursor != '-') return false;
    ++cursor;
    if (!parse_hex(cursor, end, mapping.end) || cursor >= end || *cursor != ' ') return false;
    ++cursor;
    if (end - cursor < 3) return false;
    mapping.protection = (cursor[0] == 'r' ? PROT_READ : 0) | (cursor[1] == 'w' ? PROT_WRITE : 0) |
                         (cursor[2] == 'x' ? PROT_EXEC : 0);
    return true;
}
}

bool visit_memory_mappings(MappingVisitor visitor, void* context) noexcept {
    MapsLineReader reader;
    if (!reader.opened()) return false;
    for (;;) {
        std::size_t length = 0;
        bool failed = false;
        const char* line = reader.next_line(length, failed);
        if (failed) return false;
        if (!line) return true;
        MemoryMapping mapping;
        if (parse_mapping_line(line, length, mapping) && !visitor(mapping, context)) return true;
    }
}

bool find_memory_mapping(std::uintptr_t address, MemoryMapping& mapping) noexcept {
    bool found = false;
    const bool read = for_each_memory_mapping([&](const MemoryMapping& candidate) noexcept {
        if (address >= candidate.begin && address < candidate.end) {
            mapping = candidate;
            found = true;
            return false;
        }
        return candidate.begin <= address;
    });
    return read && found;
}

bool address_is_executable(std::uintptr_t address) noexcept {
    MemoryMapping mapping;
    return find_memory_mapping(address, mapping) && (mapping.protection & PROT_EXEC) != 0;
}

std::uintptr_t memory_page_size() noexcept {
    return static_cast<std::uintptr_t>(::sysconf(_SC_PAGESIZE));
}
}
