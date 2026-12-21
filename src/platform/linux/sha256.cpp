#include "platform/linux/sha256.hpp"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace smt::platform {
namespace {
constexpr std::uint32_t round_constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

constexpr std::uint32_t initial_state[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

constexpr std::uint32_t rotate_right(std::uint32_t value, unsigned bits) noexcept {
    return (value >> bits) | (value << (32 - bits));
}

std::uint32_t big_endian_word(const unsigned char* bytes) noexcept {
    return (std::uint32_t(bytes[0]) << 24) | (std::uint32_t(bytes[1]) << 16) | (std::uint32_t(bytes[2]) << 8) |
           std::uint32_t(bytes[3]);
}
}

Sha256::Sha256() noexcept { std::memcpy(state_, initial_state, sizeof state_); }

void Sha256::compress(const unsigned char* block) noexcept {
    std::uint32_t schedule[64];
    for (unsigned i = 0; i < 16; ++i) schedule[i] = big_endian_word(block + 4 * i);
    for (unsigned i = 16; i < 64; ++i) {
        const std::uint32_t low = rotate_right(schedule[i - 15], 7) ^ rotate_right(schedule[i - 15], 18) ^ (schedule[i - 15] >> 3);
        const std::uint32_t high = rotate_right(schedule[i - 2], 17) ^ rotate_right(schedule[i - 2], 19) ^ (schedule[i - 2] >> 10);
        schedule[i] = schedule[i - 16] + low + schedule[i - 7] + high;
    }
    std::uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
    std::uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
    for (unsigned i = 0; i < 64; ++i) {
        const std::uint32_t choice = (e & f) ^ (~e & g);
        const std::uint32_t step = h + (rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25)) + choice +
                                   round_constants[i] + schedule[i];
        const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t mix = (rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22)) + majority;
        h = g; g = f; f = e; e = d + step;
        d = c; c = b; b = a; a = step + mix;
    }
    state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
    state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
}

void Sha256::add(const void* bytes, std::size_t size) noexcept {
    auto cursor = static_cast<const unsigned char*>(bytes);
    total_bytes_ += size;
    if (pending_size_) {
        const std::size_t take = size < 64 - pending_size_ ? size : 64 - pending_size_;
        std::memcpy(pending_ + pending_size_, cursor, take);
        pending_size_ += take; cursor += take; size -= take;
        if (pending_size_ < 64) return;
        compress(pending_);
        pending_size_ = 0;
    }
    for (; size >= 64; cursor += 64, size -= 64) compress(cursor);
    std::memcpy(pending_, cursor, size);
    pending_size_ = size;
}

void Sha256::finish(unsigned char (&digest)[32]) noexcept {
    const std::uint64_t total_bits = total_bytes_ * 8;
    const unsigned char marker = 0x80;
    add(&marker, 1);
    const unsigned char zero = 0;
    while (pending_size_ != 56) add(&zero, 1);
    unsigned char length[8];
    for (unsigned i = 0; i < 8; ++i) length[i] = static_cast<unsigned char>(total_bits >> (56 - 8 * i));
    add(length, 8);
    for (unsigned i = 0; i < 8; ++i)
        for (unsigned j = 0; j < 4; ++j) digest[4 * i + j] = static_cast<unsigned char>(state_[i] >> (24 - 8 * j));
}

void Sha256::finish_hex(char (&hex)[65]) noexcept {
    unsigned char digest[32];
    finish(digest);
    constexpr char alphabet[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i) {
        hex[2 * i] = alphabet[digest[i] >> 4];
        hex[2 * i + 1] = alphabet[digest[i] & 15];
    }
    hex[64] = 0;
}

void sha256_hex(const void* bytes, std::size_t size, char (&hex)[65]) noexcept {
    Sha256 hash;
    hash.add(bytes, size);
    hash.finish_hex(hex);
}

bool sha256_path(const char* path, char (&hex)[65]) noexcept {
    const int file = ::open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) return false;
    Sha256 hash;
    unsigned char buffer[1 << 14];
    bool ok = true;
    for (;;) {
        const ssize_t got = ::read(file, buffer, sizeof buffer);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { ok = false; break; }
        if (got == 0) break;
        hash.add(buffer, static_cast<std::size_t>(got));
    }
    ::close(file);
    if (ok) hash.finish_hex(hex);
    return ok;
}
}
