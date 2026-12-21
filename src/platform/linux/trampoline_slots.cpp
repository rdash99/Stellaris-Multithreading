#include "platform/linux/trampoline_slots.hpp"
#include "platform/linux/proc_maps.hpp"
#include <cerrno>
#include <sys/mman.h>
#include <vector>

namespace smt::platform {
namespace {
constexpr std::size_t slots_per_block = trampoline_block_size / trampoline_slot_size;
constexpr std::uint64_t all_slots_used = ~std::uint64_t{0};
constexpr std::uintptr_t lowest_user_address = 0x10000;
constexpr std::uintptr_t highest_user_address = 0x00007FFFFFFFF000;
constexpr int placement_attempts = 16;
constexpr int executable_protection = PROT_READ | PROT_EXEC;
constexpr int writable_executable_protection = PROT_READ | PROT_WRITE | PROT_EXEC;

static_assert(slots_per_block == 64, "the slot mask holds one bit per slot");

struct TrampolineBlock {
    std::uintptr_t base = 0;
    std::uint64_t used = 0;
    bool reopenable = true;
};

std::vector<TrampolineBlock> blocks;

std::uintptr_t distance_between(std::uintptr_t a, std::uintptr_t b) noexcept { return a > b ? a - b : b - a; }

bool block_reaches(std::uintptr_t base, std::uintptr_t origin) noexcept {
    return distance_between(base, origin) <= trampoline_reach &&
           distance_between(base + trampoline_block_size, origin) <= trampoline_reach;
}

struct ReachWindow {
    std::uintptr_t lowest = 0;
    std::uintptr_t highest = 0;
};

ReachWindow reach_window(std::uintptr_t origin) noexcept {
    ReachWindow window;
    window.lowest = origin > lowest_user_address + trampoline_reach ? origin - trampoline_reach : lowest_user_address;
    const std::uintptr_t top = origin < highest_user_address - trampoline_reach ? origin + trampoline_reach
                                                                                : highest_user_address;
    window.highest = top - trampoline_block_size;
    return window;
}

std::uintptr_t round_up(std::uintptr_t value, std::uintptr_t alignment) noexcept {
    return (value + alignment - 1) & ~(alignment - 1);
}

std::uintptr_t round_down(std::uintptr_t value, std::uintptr_t alignment) noexcept { return value & ~(alignment - 1); }

struct NearestGap {
    std::uintptr_t origin = 0;
    ReachWindow window;
    std::uintptr_t previous_end = lowest_user_address;
    std::uintptr_t best = 0;
    std::uintptr_t best_distance = ~std::uintptr_t{0};

    void consider_gap(std::uintptr_t gap_begin, std::uintptr_t gap_end) noexcept {
        const std::uintptr_t page_size = memory_page_size();
        std::uintptr_t first = round_up(gap_begin, page_size);
        if (gap_end < trampoline_block_size) return;
        std::uintptr_t last = round_down(gap_end - trampoline_block_size, page_size);
        if (first < window.lowest) first = round_up(window.lowest, page_size);
        if (last > window.highest) last = round_down(window.highest, page_size);
        if (first > last) return;
        std::uintptr_t candidate = round_down(origin, page_size);
        if (candidate < first) candidate = first;
        if (candidate > last) candidate = last;
        const std::uintptr_t distance = distance_between(candidate, origin);
        if (distance < best_distance) {
            best = candidate;
            best_distance = distance;
        }
    }
};

std::uintptr_t nearest_free_block_address(std::uintptr_t origin) noexcept {
    NearestGap search;
    search.origin = origin;
    search.window = reach_window(origin);
    const bool read = for_each_memory_mapping([&](const MemoryMapping& mapping) noexcept {
        if (mapping.begin > search.previous_end) search.consider_gap(search.previous_end, mapping.begin);
        if (mapping.end > search.previous_end) search.previous_end = mapping.end;
        return search.previous_end <= search.window.highest + trampoline_block_size;
    });
    if (!read) return 0;
    if (search.previous_end < highest_user_address) search.consider_gap(search.previous_end, highest_user_address);
    return search.best;
}

std::uintptr_t map_block_near(std::uintptr_t origin) noexcept {
    for (int attempt = 0; attempt < placement_attempts; ++attempt) {
        const std::uintptr_t wanted = nearest_free_block_address(origin);
        if (wanted == 0) return 0;
        void* placed = ::mmap(reinterpret_cast<void*>(wanted), trampoline_block_size, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (placed == MAP_FAILED) {
            if (errno == EEXIST) continue;
            return 0;
        }
        const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(placed);
        if (address == wanted && block_reaches(address, origin)) return address;
        ::munmap(placed, trampoline_block_size);
    }
    return 0;
}

int first_free_slot(std::uint64_t used) noexcept {
    return used == all_slots_used ? -1 : __builtin_ctzll(~used);
}

void* claim_slot(TrampolineBlock& block) noexcept {
    const int index = first_free_slot(block.used);
    block.used |= std::uint64_t{1} << index;
    return reinterpret_cast<void*>(block.base + static_cast<std::uintptr_t>(index) * trampoline_slot_size);
}

TrampolineBlock* block_holding(const void* slot) noexcept {
    const std::uintptr_t address = reinterpret_cast<std::uintptr_t>(slot);
    for (TrampolineBlock& block : blocks)
        if (address >= block.base && address < block.base + trampoline_block_size) return &block;
    return nullptr;
}

void* reopen_existing_block(std::uintptr_t origin) noexcept {
    for (TrampolineBlock& block : blocks) {
        if (!block.reopenable || block.used == all_slots_used || !block_reaches(block.base, origin)) continue;
        if (::mprotect(reinterpret_cast<void*>(block.base), trampoline_block_size, writable_executable_protection) != 0) {
            block.reopenable = false;
            continue;
        }
        return claim_slot(block);
    }
    return nullptr;
}
}

void* open_trampoline_slot(const void* origin) noexcept {
    const std::uintptr_t origin_address = reinterpret_cast<std::uintptr_t>(origin);
    if (void* slot = reopen_existing_block(origin_address)) return slot;
    const std::uintptr_t base = map_block_near(origin_address);
    if (base == 0) return nullptr;
    try {
        blocks.push_back(TrampolineBlock{base, 0, true});
    } catch (...) {
        ::munmap(reinterpret_cast<void*>(base), trampoline_block_size);
        return nullptr;
    }
    return claim_slot(blocks.back());
}

bool close_trampoline_slot(void* slot) noexcept {
    TrampolineBlock* block = block_holding(slot);
    return block && ::mprotect(reinterpret_cast<void*>(block->base), trampoline_block_size, executable_protection) == 0;
}

void release_trampoline_slot(void* slot) noexcept {
    TrampolineBlock* block = block_holding(slot);
    if (!block) return;
    const std::uintptr_t index = (reinterpret_cast<std::uintptr_t>(slot) - block->base) / trampoline_slot_size;
    block->used &= ~(std::uint64_t{1} << index);
    ::mprotect(reinterpret_cast<void*>(block->base), trampoline_block_size, executable_protection);
}

void release_all_trampoline_blocks() noexcept {
    for (const TrampolineBlock& block : blocks) ::munmap(reinterpret_cast<void*>(block.base), trampoline_block_size);
    blocks.clear();
}

std::size_t trampoline_block_count() noexcept { return blocks.size(); }
}
