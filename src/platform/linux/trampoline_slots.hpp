#pragma once
#include <cstddef>
#include <cstdint>

namespace smt::platform {
inline constexpr std::size_t trampoline_slot_size = 64;
inline constexpr std::size_t trampoline_block_size = 4096;
inline constexpr std::uintptr_t trampoline_reach = 0x7FF00000;

void* open_trampoline_slot(const void* origin) noexcept;
bool close_trampoline_slot(void* slot) noexcept;
void release_trampoline_slot(void* slot) noexcept;
void release_all_trampoline_blocks() noexcept;
std::size_t trampoline_block_count() noexcept;
}
