#pragma once
#include <cstddef>
#include <cstdint>

namespace smt::platform {
struct MemoryMapping {
    std::uintptr_t begin = 0;
    std::uintptr_t end = 0;
    int protection = 0;
};

using MappingVisitor = bool (*)(const MemoryMapping& mapping, void* context) noexcept;

bool visit_memory_mappings(MappingVisitor visitor, void* context) noexcept;
bool find_memory_mapping(std::uintptr_t address, MemoryMapping& mapping) noexcept;
bool address_is_executable(std::uintptr_t address) noexcept;
std::uintptr_t memory_page_size() noexcept;

template <class Visitor> bool for_each_memory_mapping(Visitor&& visitor) noexcept {
    return visit_memory_mappings(
        [](const MemoryMapping& mapping, void* context) noexcept { return (*static_cast<Visitor*>(context))(mapping); },
        &visitor);
}
}
