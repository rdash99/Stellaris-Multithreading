#include "MinHook.h"
#include "platform/linux/code_write.hpp"
#include "platform/linux/minhook_linux.hpp"
#include "platform/linux/proc_maps.hpp"
#include "platform/linux/thread_freeze.hpp"
#include "platform/linux/trampoline_slots.hpp"
#include <climits>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

extern "C" {
#include "hde/hde64.h"
#include "trampoline.h"
}

extern "C" BOOL IsExecutableAddress(LPVOID pAddress) {
    return smt::platform::address_is_executable(reinterpret_cast<std::uintptr_t>(pAddress)) ? TRUE : FALSE;
}

namespace smt::platform {
namespace {
constexpr std::size_t no_hook = SIZE_MAX;
constexpr std::size_t near_jump_size = sizeof(JMP_REL);
constexpr std::size_t short_jump_size = sizeof(JMP_REL_SHORT);
constexpr std::size_t most_instruction_boundaries = sizeof(TRAMPOLINE{}.oldIPs);
constexpr int freeze_attempts = 3;

enum class FreezeAction { disable, enable, apply_queued };

struct HookEntry {
    std::uint8_t* target = nullptr;
    std::uint8_t* relay = nullptr;
    std::uint8_t* trampoline = nullptr;
    std::uint8_t backup[near_jump_size + short_jump_size]{};
    bool patch_above = false;
    bool enabled = false;
    bool queue_enable = false;
    unsigned boundary_count = 0;
    std::uint8_t old_offsets[most_instruction_boundaries]{};
    std::uint8_t new_offsets[most_instruction_boundaries]{};

    std::uint8_t* patch_start() const noexcept { return patch_above ? target - near_jump_size : target; }
    std::size_t patch_size() const noexcept { return patch_above ? near_jump_size + short_jump_size : near_jump_size; }
};

std::mutex hooks_lock;
bool initialized = false;
std::vector<HookEntry> hooks;
FreezeOptions hook_freeze_options{2000, 2000, true};
FreezeStatus last_freeze_status = FreezeStatus::frozen;
std::size_t last_freeze_skipped = 0;

std::size_t find_hook(const void* target) noexcept {
    for (std::size_t index = 0; index < hooks.size(); ++index)
        if (hooks[index].target == target) return index;
    return no_hook;
}

std::uintptr_t relocated_ip_for_enable(const HookEntry& hook, std::uintptr_t ip) noexcept {
    for (unsigned index = 0; index < hook.boundary_count; ++index)
        if (ip == reinterpret_cast<std::uintptr_t>(hook.target) + hook.old_offsets[index])
            return reinterpret_cast<std::uintptr_t>(hook.trampoline) + hook.new_offsets[index];
    return 0;
}

std::uintptr_t relocated_ip_for_disable(const HookEntry& hook, std::uintptr_t ip) noexcept {
    if (hook.patch_above && ip == reinterpret_cast<std::uintptr_t>(hook.target) - near_jump_size)
        return reinterpret_cast<std::uintptr_t>(hook.target);
    for (unsigned index = 0; index < hook.boundary_count; ++index)
        if (ip == reinterpret_cast<std::uintptr_t>(hook.trampoline) + hook.new_offsets[index])
            return reinterpret_cast<std::uintptr_t>(hook.target) + hook.old_offsets[index];
    if (ip == reinterpret_cast<std::uintptr_t>(hook.relay)) return reinterpret_cast<std::uintptr_t>(hook.target);
    return 0;
}

bool desired_state(const HookEntry& hook, FreezeAction action) noexcept {
    switch (action) {
    case FreezeAction::disable: return false;
    case FreezeAction::enable: return true;
    case FreezeAction::apply_queued: return hook.queue_enable;
    }
    return hook.enabled;
}

void move_frozen_threads_out_of_patches(std::size_t only_hook, FreezeAction action) noexcept {
    const std::size_t first = only_hook == no_hook ? 0 : only_hook;
    const std::size_t end = only_hook == no_hook ? hooks.size() : only_hook + 1;
    for (std::size_t thread = 0; thread < frozen_thread_count(); ++thread) {
        std::uintptr_t ip = frozen_thread(thread).instruction_pointer;
        bool moved = false;
        for (std::size_t index = first; index < end; ++index) {
            const HookEntry& hook = hooks[index];
            const bool enable = desired_state(hook, action);
            if (hook.enabled == enable) continue;
            const std::uintptr_t relocated = enable ? relocated_ip_for_enable(hook, ip) : relocated_ip_for_disable(hook, ip);
            if (relocated == 0) continue;
            ip = relocated;
            moved = true;
        }
        if (moved) redirect_frozen_thread(thread, ip);
    }
}

MH_STATUS write_hook_state(HookEntry& hook, bool enable) noexcept {
    std::uint8_t patch[near_jump_size + short_jump_size];
    std::uint8_t* const start = hook.patch_start();
    if (enable) {
        JMP_REL jump{0xE9, static_cast<UINT32>(hook.relay - (start + near_jump_size))};
        std::memcpy(patch, &jump, sizeof jump);
        if (hook.patch_above) {
            JMP_REL_SHORT back{0xEB, static_cast<UINT8>(0 - (short_jump_size + near_jump_size))};
            std::memcpy(patch + near_jump_size, &back, sizeof back);
        }
    } else {
        std::memcpy(patch, hook.backup, hook.patch_size());
    }
    if (!write_code(start, patch, hook.patch_size()).written) return MH_ERROR_MEMORY_PROTECT;
    hook.enabled = enable;
    hook.queue_enable = enable;
    return MH_OK;
}

bool worth_another_freeze(FreezeStatus status) noexcept {
    return status == FreezeStatus::thread_did_not_stop || status == FreezeStatus::thread_blocks_signal ||
           status == FreezeStatus::threads_kept_appearing || status == FreezeStatus::previous_threads_still_parked;
}

template <class Apply> MH_STATUS with_world_frozen(std::size_t only_hook, FreezeAction action, Apply apply) noexcept {
    for (int attempt = 0; attempt < freeze_attempts; ++attempt) {
        ThreadFreeze freeze(hook_freeze_options);
        last_freeze_status = freeze.status();
        last_freeze_skipped = skipped_thread_count();
        if (!freeze.frozen()) {
            if (worth_another_freeze(freeze.status())) continue;
            return MH_UNKNOWN;
        }
        move_frozen_threads_out_of_patches(only_hook, action);
        return apply();
    }
    return MH_UNKNOWN;
}

MH_STATUS apply_to_differing_hooks(FreezeAction action) noexcept {
    std::size_t first = no_hook;
    for (std::size_t index = 0; index < hooks.size() && first == no_hook; ++index)
        if (hooks[index].enabled != desired_state(hooks[index], action)) first = index;
    if (first == no_hook) return MH_OK;
    return with_world_frozen(no_hook, action, [&]() noexcept {
        for (std::size_t index = first; index < hooks.size(); ++index) {
            HookEntry& hook = hooks[index];
            const bool enable = desired_state(hook, action);
            if (hook.enabled == enable) continue;
            const MH_STATUS status = write_hook_state(hook, enable);
            if (status != MH_OK) return status;
        }
        return MH_OK;
    });
}

std::uintptr_t rip_relative_destination(std::uintptr_t instruction) noexcept {
    hde64s decoded;
    hde64_disasm(reinterpret_cast<const void*>(instruction), &decoded);
    if ((decoded.flags & F_ERROR) || (decoded.modrm & 0xC7) != 0x05) return 0;
    return instruction + decoded.len + static_cast<std::int64_t>(static_cast<std::int32_t>(decoded.disp.disp32));
}

bool trampoline_keeps_rip_relative_operands(const TRAMPOLINE& made) noexcept {
    const auto target = reinterpret_cast<std::uintptr_t>(made.pTarget);
    const auto trampoline = reinterpret_cast<std::uintptr_t>(made.pTrampoline);
    for (unsigned index = 0; index < made.nIP && made.oldIPs[index] < near_jump_size; ++index) {
        const std::uintptr_t original = rip_relative_destination(target + made.oldIPs[index]);
        if (original == 0) continue;
        if (rip_relative_destination(trampoline + made.newIPs[index]) != original) return false;
    }
    return true;
}

MH_STATUS build_hook(void* target, void* detour, void** original) noexcept {
    void* slot = open_trampoline_slot(target);
    if (!slot) return MH_ERROR_MEMORY_ALLOC;
    TRAMPOLINE made{};
    made.pTarget = target;
    made.pDetour = detour;
    made.pTrampoline = slot;
    const bool created = CreateTrampolineFunction(&made) && trampoline_keeps_rip_relative_operands(made);
    if (!created || !close_trampoline_slot(slot)) {
        release_trampoline_slot(slot);
        return created ? MH_ERROR_MEMORY_PROTECT : MH_ERROR_UNSUPPORTED_FUNCTION;
    }
    HookEntry hook;
    hook.target = static_cast<std::uint8_t*>(target);
    hook.relay = static_cast<std::uint8_t*>(made.pRelay);
    hook.trampoline = static_cast<std::uint8_t*>(made.pTrampoline);
    hook.patch_above = made.patchAbove != FALSE;
    hook.boundary_count = made.nIP;
    std::memcpy(hook.old_offsets, made.oldIPs, sizeof hook.old_offsets);
    std::memcpy(hook.new_offsets, made.newIPs, sizeof hook.new_offsets);
    std::memcpy(hook.backup, hook.patch_start(), hook.patch_size());
    try {
        hooks.push_back(hook);
    } catch (...) {
        release_trampoline_slot(slot);
        return MH_ERROR_MEMORY_ALLOC;
    }
    if (original) *original = slot;
    return MH_OK;
}

MH_STATUS switch_hook(void* target, bool enable) noexcept {
    std::lock_guard guard(hooks_lock);
    if (!initialized) return MH_ERROR_NOT_INITIALIZED;
    if (target == MH_ALL_HOOKS) return apply_to_differing_hooks(enable ? FreezeAction::enable : FreezeAction::disable);
    const std::size_t index = find_hook(target);
    if (index == no_hook) return MH_ERROR_NOT_CREATED;
    if (hooks[index].enabled == enable) return enable ? MH_ERROR_ENABLED : MH_ERROR_DISABLED;
    const FreezeAction action = enable ? FreezeAction::enable : FreezeAction::disable;
    return with_world_frozen(index, action, [&]() noexcept { return write_hook_state(hooks[index], enable); });
}

MH_STATUS queue_hook(void* target, bool enable) noexcept {
    std::lock_guard guard(hooks_lock);
    if (!initialized) return MH_ERROR_NOT_INITIALIZED;
    if (target == MH_ALL_HOOKS) {
        for (HookEntry& hook : hooks) hook.queue_enable = enable;
        return MH_OK;
    }
    const std::size_t index = find_hook(target);
    if (index == no_hook) return MH_ERROR_NOT_CREATED;
    hooks[index].queue_enable = enable;
    return MH_OK;
}
}

void configure_hook_freeze(const FreezeOptions& options) noexcept {
    std::lock_guard guard(hooks_lock);
    hook_freeze_options = options;
}

FreezeStatus last_hook_freeze_status() noexcept {
    std::lock_guard guard(hooks_lock);
    return last_freeze_status;
}

std::size_t last_hook_freeze_skipped_threads() noexcept {
    std::lock_guard guard(hooks_lock);
    return last_freeze_skipped;
}
}

using namespace smt::platform;

extern "C" {
MH_STATUS WINAPI MH_Initialize(VOID) {
    std::lock_guard guard(hooks_lock);
    if (initialized) return MH_ERROR_ALREADY_INITIALIZED;
    try {
        hooks.reserve(128);
    } catch (...) {
        return MH_ERROR_MEMORY_ALLOC;
    }
    initialized = true;
    return MH_OK;
}

MH_STATUS WINAPI MH_Uninitialize(VOID) {
    std::lock_guard guard(hooks_lock);
    if (!initialized) return MH_ERROR_NOT_INITIALIZED;
    const MH_STATUS status = apply_to_differing_hooks(FreezeAction::disable);
    if (status != MH_OK) return status;
    hooks.clear();
    release_all_trampoline_blocks();
    initialized = false;
    return MH_OK;
}

MH_STATUS WINAPI MH_CreateHook(LPVOID pTarget, LPVOID pDetour, LPVOID* ppOriginal) {
    std::lock_guard guard(hooks_lock);
    if (!initialized) return MH_ERROR_NOT_INITIALIZED;
    if (!IsExecutableAddress(pTarget) || !IsExecutableAddress(pDetour)) return MH_ERROR_NOT_EXECUTABLE;
    if (find_hook(pTarget) != no_hook) return MH_ERROR_ALREADY_CREATED;
    return build_hook(pTarget, pDetour, ppOriginal);
}

MH_STATUS WINAPI MH_CreateHookApi(LPCWSTR, LPCSTR, LPVOID, LPVOID*) { return MH_ERROR_MODULE_NOT_FOUND; }

MH_STATUS WINAPI MH_CreateHookApiEx(LPCWSTR, LPCSTR, LPVOID, LPVOID*, LPVOID*) { return MH_ERROR_MODULE_NOT_FOUND; }

MH_STATUS WINAPI MH_RemoveHook(LPVOID pTarget) {
    std::lock_guard guard(hooks_lock);
    if (!initialized) return MH_ERROR_NOT_INITIALIZED;
    const std::size_t index = find_hook(pTarget);
    if (index == no_hook) return MH_ERROR_NOT_CREATED;
    if (hooks[index].enabled) {
        const MH_STATUS status = with_world_frozen(index, FreezeAction::disable,
                                                   [&]() noexcept { return write_hook_state(hooks[index], false); });
        if (status != MH_OK) return status;
    }
    release_trampoline_slot(hooks[index].trampoline);
    hooks.erase(hooks.begin() + static_cast<std::ptrdiff_t>(index));
    return MH_OK;
}

MH_STATUS WINAPI MH_EnableHook(LPVOID pTarget) { return switch_hook(pTarget, true); }

MH_STATUS WINAPI MH_DisableHook(LPVOID pTarget) { return switch_hook(pTarget, false); }

MH_STATUS WINAPI MH_QueueEnableHook(LPVOID pTarget) { return queue_hook(pTarget, true); }

MH_STATUS WINAPI MH_QueueDisableHook(LPVOID pTarget) { return queue_hook(pTarget, false); }

MH_STATUS WINAPI MH_ApplyQueued(VOID) {
    std::lock_guard guard(hooks_lock);
    if (!initialized) return MH_ERROR_NOT_INITIALIZED;
    return apply_to_differing_hooks(FreezeAction::apply_queued);
}

const char* WINAPI MH_StatusToString(MH_STATUS status) {
    switch (status) {
    case MH_UNKNOWN: return "MH_UNKNOWN";
    case MH_OK: return "MH_OK";
    case MH_ERROR_ALREADY_INITIALIZED: return "MH_ERROR_ALREADY_INITIALIZED";
    case MH_ERROR_NOT_INITIALIZED: return "MH_ERROR_NOT_INITIALIZED";
    case MH_ERROR_ALREADY_CREATED: return "MH_ERROR_ALREADY_CREATED";
    case MH_ERROR_NOT_CREATED: return "MH_ERROR_NOT_CREATED";
    case MH_ERROR_ENABLED: return "MH_ERROR_ENABLED";
    case MH_ERROR_DISABLED: return "MH_ERROR_DISABLED";
    case MH_ERROR_NOT_EXECUTABLE: return "MH_ERROR_NOT_EXECUTABLE";
    case MH_ERROR_UNSUPPORTED_FUNCTION: return "MH_ERROR_UNSUPPORTED_FUNCTION";
    case MH_ERROR_MEMORY_ALLOC: return "MH_ERROR_MEMORY_ALLOC";
    case MH_ERROR_MEMORY_PROTECT: return "MH_ERROR_MEMORY_PROTECT";
    case MH_ERROR_MODULE_NOT_FOUND: return "MH_ERROR_MODULE_NOT_FOUND";
    case MH_ERROR_FUNCTION_NOT_FOUND: return "MH_ERROR_FUNCTION_NOT_FOUND";
    }
    return "(unknown)";
}
}
