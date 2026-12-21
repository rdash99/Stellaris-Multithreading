#include "call_redirect.hpp"
#include "code_patch.hpp"
#include "platform/linux/proc_maps.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <sys/mman.h>

namespace smt {
namespace {
constexpr std::size_t relay_size = 16;
constexpr std::size_t page_size = 0x1000;
constexpr std::size_t most_relays = page_size / relay_size;
constexpr std::uintptr_t reach = 0x7ff00000;
constexpr std::uintptr_t lowest_user_address = 0x10000;
constexpr std::uintptr_t highest_user_address = 0x00007ffffffff000;
constexpr int placement_attempts = 16;
constexpr std::size_t near_call_length = 5;
constexpr std::uint8_t near_call_opcode = 0xe8;
constexpr std::uint8_t one_byte_nop = 0x90;
constexpr std::uint8_t jump_through_next_quadword[6] = {0xff, 0x25, 0, 0, 0, 0};

static_assert(sizeof jump_through_next_quadword + sizeof(void*) <= relay_size);

bool within_near_call_reach(std::uintptr_t from, std::uintptr_t to) noexcept {
    const auto distance = static_cast<std::int64_t>(to - from);
    return distance >= INT32_MIN && distance <= INT32_MAX;
}

std::uintptr_t page_at_or_below(std::uintptr_t address) noexcept { return address & ~(page_size - 1); }

std::uintptr_t page_at_or_above(std::uintptr_t address) noexcept { return page_at_or_below(address + page_size - 1); }

struct FreePagesAround {
    std::uintptr_t target, lowest, highest;
    std::uintptr_t nearest_below = 0, nearest_above = 0;

    explicit FreePagesAround(std::uintptr_t address) noexcept
        : target(address), lowest(address > reach + lowest_user_address ? address - reach : lowest_user_address),
          highest(std::min(address + reach, highest_user_address)) {}

    void consider_gap(std::uintptr_t gap_begin, std::uintptr_t gap_end) noexcept {
        const std::uintptr_t first = page_at_or_above(std::max(gap_begin, lowest));
        const std::uintptr_t end = page_at_or_below(std::min(gap_end, highest));
        if (end < first + page_size) return;
        const std::uintptr_t last = end - page_size;
        if (first <= target) nearest_below = std::min(last, page_at_or_below(target));
        else if (!nearest_above) nearest_above = first;
    }
};

std::uintptr_t free_page_near(std::uintptr_t target) noexcept {
    FreePagesAround pages(target);
    std::uintptr_t previous_end = lowest_user_address;
    const bool read = platform::for_each_memory_mapping([&](const platform::MemoryMapping& mapping) noexcept {
        if (mapping.begin > previous_end) pages.consider_gap(previous_end, mapping.begin);
        previous_end = std::max(previous_end, mapping.end);
        return previous_end < pages.highest;
    });
    if (!read) return 0;
    if (previous_end < pages.highest) pages.consider_gap(previous_end, pages.highest);
    return pages.nearest_below ? pages.nearest_below : pages.nearest_above;
}

struct Relay { unsigned char* site; const void* function; };

bool prepare_relays(const Relay* relays, std::size_t count, std::uint32_t length, CallRedirect* out) noexcept {
    unsigned char* page = allocate_code_page_near(reinterpret_cast<std::uintptr_t>(relays[0].site));
    if (!page) return false;
    const auto page_begin = reinterpret_cast<std::uintptr_t>(page);
    for (std::size_t i = 0; i < count; ++i) {
        const auto after_call = reinterpret_cast<std::uintptr_t>(relays[i].site) + near_call_length;
        if (!within_near_call_reach(after_call, page_begin) || !within_near_call_reach(after_call, page_begin + page_size)) {
            ::munmap(page, page_size);
            return false;
        }
        unsigned char* relay = page + i * relay_size;
        std::memcpy(relay, jump_through_next_quadword, sizeof jump_through_next_quadword);
        std::memcpy(relay + sizeof jump_through_next_quadword, &relays[i].function, sizeof relays[i].function);
    }
    if (::mprotect(page, page_size, PROT_READ | PROT_EXEC) != 0) {
        ::munmap(page, page_size);
        return false;
    }
    for (std::size_t i = 0; i < count; ++i) {
        CallRedirect& redirect = out[i];
        redirect = CallRedirect{};
        redirect.site = relays[i].site;
        redirect.length = length;
        std::memcpy(redirect.original, relays[i].site, length);
        const auto displacement = static_cast<std::int32_t>(page + i * relay_size - (relays[i].site + near_call_length));
        redirect.patched[0] = near_call_opcode;
        std::memcpy(redirect.patched + 1, &displacement, sizeof displacement);
        if (length > near_call_length) redirect.patched[near_call_length] = one_byte_nop;
    }
    return true;
}
}

unsigned char* allocate_code_page_near(std::uintptr_t target) noexcept {
    for (int attempt = 0; attempt < placement_attempts; ++attempt) {
        const std::uintptr_t wanted = free_page_near(target);
        if (!wanted) return nullptr;
        void* placed = ::mmap(reinterpret_cast<void*>(wanted), page_size, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (placed == MAP_FAILED) {
            if (errno == EEXIST) continue;
            return nullptr;
        }
        if (reinterpret_cast<std::uintptr_t>(placed) == wanted) return static_cast<unsigned char*>(placed);
        ::munmap(placed, page_size);
    }
    return nullptr;
}

bool is_indirect_call(const unsigned char* site, std::uint32_t slot_offset) noexcept {
    std::uint32_t displacement;
    std::memcpy(&displacement, site + 2, sizeof displacement);
    return site[0] == 0xff && site[1] == 0x90 && displacement == slot_offset;
}

bool prepare_call_redirects(const CallSiteTarget* targets, std::size_t count, CallRedirect* out) noexcept {
    if (!count || count > most_relays) return false;
    Relay relays[most_relays];
    for (std::size_t i = 0; i < count; ++i) {
        if (!targets[i].site || !targets[i].function || !is_indirect_call(targets[i].site, targets[i].slot_offset)) return false;
        relays[i] = {targets[i].site, targets[i].function};
    }
    return prepare_relays(relays, count, call_redirect_length, out);
}

bool is_direct_call(const unsigned char* site, const void* callee) noexcept {
    std::int32_t displacement;
    std::memcpy(&displacement, site + 1, sizeof displacement);
    return site[0] == near_call_opcode && site + near_call_length + displacement == static_cast<const unsigned char*>(callee);
}

bool prepare_direct_call_redirects(const DirectCallTarget* targets, std::size_t count, CallRedirect* out) noexcept {
    if (!count || count > most_relays) return false;
    Relay relays[most_relays];
    for (std::size_t i = 0; i < count; ++i) {
        if (!targets[i].site || !targets[i].function || !targets[i].callee || !is_direct_call(targets[i].site, targets[i].callee))
            return false;
        relays[i] = {targets[i].site, targets[i].function};
    }
    return prepare_relays(relays, count, direct_call_length, out);
}

bool apply_call_redirects(const CallRedirect* redirects, std::size_t count, bool restore) noexcept {
    LivePatch patches[most_relays];
    if (count > most_relays) return false;
    for (std::size_t i = 0; i < count; ++i)
        patches[i] = {redirects[i].site, redirects[i].length, redirects[i].original, redirects[i].patched};
    return apply_live_patches(patches, count, restore);
}
}
