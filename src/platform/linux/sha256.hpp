#pragma once
#include <cstddef>
#include <cstdint>

namespace smt::platform {
class Sha256 {
public:
    Sha256() noexcept;
    void add(const void* bytes, std::size_t size) noexcept;
    void finish(unsigned char (&digest)[32]) noexcept;
    void finish_hex(char (&hex)[65]) noexcept;

private:
    void compress(const unsigned char* block) noexcept;
    std::uint32_t state_[8];
    unsigned char pending_[64];
    std::size_t pending_size_ = 0;
    std::uint64_t total_bytes_ = 0;
};

void sha256_hex(const void* bytes, std::size_t size, char (&hex)[65]) noexcept;
bool sha256_path(const char* path, char (&hex)[65]) noexcept;
}
