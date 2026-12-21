#include "platform/linux/linux_start.hpp"
#include "MinHook.h"
#include "build_guard.hpp"
#include "code_patch.hpp"
#include "define_tuning.hpp"
#include "dll_files.hpp"
#include "engine_task_threads.hpp"
#include "render_cap.hpp"
#include "feature_names.hpp"
#include "flag_scan.hpp"
#include "mega_afford_cache.hpp"
#include "multiplayer_latch.hpp"
#include "numeric_fixes.hpp"
#include "parallel_guard.hpp"
#include "tick_batch.hpp"
#include "platform/linux/host_image.hpp"
#include <cstdio>
#include <cstring>

namespace smt::platform {
namespace {
constexpr std::uint64_t in_place_features = fleet_parallel_grain;

struct RunningFeatures {
    unsigned char* base = nullptr;
    const BuildAdapter* build = nullptr;
    LivePatch numeric[2]{};
    std::size_t numeric_count = 0;
    std::uint64_t code_patched = 0;
    bool hooks_on = false;
    bool defines_tuned = false;
    bool numeric_patched = false;
};
RunningFeatures running;

bool includes(FeatureSet set, FeatureSet feature) noexcept { return static_cast<bool>(set & feature); }

bool expected_routine(unsigned char* base, const Routine& routine) noexcept {
    return routine.size && expected_code(base + routine.rva, routine.size, routine.sha256);
}

LinuxStartResult refuse(LinuxStartResult result, std::uint32_t status, const char* reason) noexcept {
    result.status = status;
    result.started = {};
    std::snprintf(result.reason, sizeof result.reason, "%s", reason);
    return result;
}

void record_failure(const char* what, const void* address, const char* reason) noexcept {
    char text[400];
    std::snprintf(text, sizeof text, "start: %s at %p: %s", what, address, reason);
    append_dll_log(text);
}

bool queue_hook(void* target, void* detour, void** original) noexcept {
    return MH_CreateHook(target, detour, original) == MH_OK && MH_QueueEnableHook(target) == MH_OK;
}

bool apply_in_place_patches(FeatureSet requested) noexcept {
    const std::uint64_t patched = requested.first & in_place_features;
    if (patched) {
        if (!apply_code_patches(running.base, *running.build, patched)) return false;
        running.code_patched = patched;
    }
    running.numeric_count = numeric_fix_patches(running.base, running.build->numeric_fixes, requested.second, running.numeric);
    if (running.numeric_count) {
        if (!apply_live_patches(running.numeric, running.numeric_count)) return false;
        running.numeric_patched = true;
    }
    return true;
}

bool restore_in_place_patches() noexcept {
    if (running.numeric_patched && apply_live_patches(running.numeric, running.numeric_count, true))
        running.numeric_patched = false;
    if (running.code_patched && apply_code_patches(running.base, *running.build, running.code_patched, true))
        running.code_patched = 0;
    return !running.numeric_patched && !running.code_patched;
}

MultiplayerState read_session(void*) noexcept { return armed_multiplayer_state(); }

bool leave_session_to_the_engine(void*) noexcept {
    if (!shut_down_features()) return false;
    append_dll_log("multiplayer: a session was opened, so every feature is off until the game is restarted");
    return true;
}

void name_features(FeatureSet set, char* out, std::size_t size) noexcept {
    std::size_t used = 0;
    out[0] = 0;
    for (const FeatureName& entry : feature_names) {
        if (!includes(set, entry.bit)) continue;
        const int wrote = std::snprintf(out + used, size - used, "%s%.*s", used ? ", " : "",
                                        static_cast<int>(entry.name.size()), entry.name.data());
        if (wrote < 0 || static_cast<std::size_t>(wrote) >= size - used) return;
        used += static_cast<std::size_t>(wrote);
    }
}
}

bool parse_feature_list(const char* text, FeatureSet& features, char (&unknown)[64]) noexcept {
    features = {};
    unknown[0] = 0;
    const char* cursor = text;
    while (cursor && *cursor) {
        while (*cursor == ',' || *cursor == ' ') ++cursor;
        const char* end = cursor;
        while (*end && *end != ',' && *end != ' ') ++end;
        if (end == cursor) break;
        const std::string_view word(cursor, static_cast<std::size_t>(end - cursor));
        bool known = false;
        for (const FeatureName& entry : feature_names)
            if (entry.name == word) { features |= entry.bit; known = true; }
        if (!known) {
            std::snprintf(unknown, sizeof unknown, "%.*s", static_cast<int>(word.size()), word.data());
            return false;
        }
        cursor = end;
    }
    return true;
}

LinuxStartResult start_features(unsigned char* base, const BuildAdapter& build, FeatureSet requested) noexcept {
    LinuxStartResult result;
    result.build = &build;
    result.requested = requested;
    if (!requested) return refuse(result, unavailable_feature, "no feature was requested");
    if (const FeatureSet unported = requested & ~linux_ported_features) {
        char names[200];
        name_features(unported, names, sizeof names);
        char reason[240];
        std::snprintf(reason, sizeof reason, "not ported to Linux yet: %s", names);
        return refuse(result, unavailable_feature, reason);
    }
    if (const FeatureSet missing = unavailable_features(build, requested)) {
        char names[200];
        name_features(missing, names, sizeof names);
        char reason[240];
        std::snprintf(reason, sizeof reason, "not qualified for build %s: %s", build.id, names);
        return refuse(result, unavailable_feature, reason);
    }
    if (!expected_routine(base, build.multiplayer.routine))
        return refuse(result, modified_code, "the engine's multiplayer test is missing or differs from the reviewed one");
    if (read_multiplayer(base, build.multiplayer) != MultiplayerState::single_player)
        return refuse(result, multiplayer_session, "the mod is for single-player games only");
    const std::uint64_t in_place = requested.first & in_place_features;
    if (in_place && !code_patches_match(base, build, in_place))
        return refuse(result, modified_code, "fleet_parallel_grain: the parallel ship update differs from the reviewed one");
    if (!numeric_fixes_match(base, build.numeric_fixes, requested.second))
        return refuse(result, modified_code, "numeric_resource_amount: AddResource differs from the reviewed one");
    const bool threads = includes(requested, Feature2::engine_task_threads);
    const EngineTaskThreadsLayout& pool = build.engine_task_threads;
    if (threads && (!expected_routine(base, pool.spawn) || !expected_routine(base, pool.publish) ||
                    !expected_routine(base, pool.resize)))
        return refuse(result, modified_code, "engine_task_threads: the job system's routines differ from the reviewed ones");
    const bool defines = includes(requested, define_tuning);
    if (defines && !defines_match(base, build))
        return refuse(result, modified_code, "define_tuning: a define's registration or reader differs from the reviewed one");
    const bool frames = includes(requested, render_cap);
    if (frames && !render_cap_routines_match(base, build))
        return refuse(result, modified_code, "render_cap: RenderFrame or the micro update differs from the reviewed one");
    const bool flags = includes(requested, flag_simd);
    if (flags && !flag_simd_routine_matches(base, build))
        return refuse(result, modified_code, "flag_simd: the flag trigger's evaluator differs from the reviewed one");
    const bool afford = includes(requested, mega_afford_cache);
    if (afford && !mega_afford_routines_match(base, build))
        return refuse(result, modified_code, "mega_afford_cache: the megastructure search differs from the reviewed one");
    const bool ticks = includes(requested, tick_batch);
    if (ticks && !tick_batch_routines_match(base, build))
        return refuse(result, modified_code, "tick_batch: the tick check differs from the reviewed one");
    if (MH_Initialize() != MH_OK) return refuse(result, hook_error, "the hook engine did not start");
    bool queued = true;
    if (defines) {
        configure_define_tuning(base, build.defines, build.define_count);
        queued = queue_hook(base + build.define_readers.int32.rva, reinterpret_cast<void*>(&int32_reader_entry),
                            reinterpret_cast<void**>(&original_int32_reader)) &&
                 queue_hook(base + build.define_readers.fixed64.rva, reinterpret_cast<void*>(&fixed64_reader_entry),
                            reinterpret_cast<void**>(&original_fixed64_reader));
    }
    if (frames && queued) {
        configure_render_cap(build.render_cap);
        queued = queue_hook(base + build.render_cap.render_frame.rva, reinterpret_cast<void*>(&render_frame_entry),
                            reinterpret_cast<void**>(&original_render_frame)) &&
                 queue_hook(base + build.render_cap.micro_update.rva, reinterpret_cast<void*>(&micro_update_entry),
                            reinterpret_cast<void**>(&original_micro_update));
    }
    if (flags && queued) {
        configure_flag_scan(build.flag_scan);
        queued = queue_hook(base + build.flag_scan.has_flag.rva, reinterpret_cast<void*>(&has_flag_entry),
                            reinterpret_cast<void**>(&original_has_flag));
    }
    if (afford && queued) {
        configure_mega_afford_cache();
        queued = queue_hook(base + build.mega_afford_cache.can_afford.rva, reinterpret_cast<void*>(&mega_can_afford_entry),
                            reinterpret_cast<void**>(&original_mega_can_afford)) &&
                 queue_hook(base + build.mega_afford_cache.find_best.rva, reinterpret_cast<void*>(&mega_find_best_entry),
                            reinterpret_cast<void**>(&original_mega_find_best));
    }
    if (ticks && queued) {
        configure_tick_batch(build.tick_batch, tick_batch_globals(base, build.tick_batch));
        queued = queue_hook(base + build.tick_batch.check_tick.rva, reinterpret_cast<void*>(&check_tick_entry),
                            reinterpret_cast<void**>(&original_check_tick));
    }
    if (threads && queued) {
        configure_engine_task_threads(base, pool);
        if (!note_engine_task_threads_running())
            queued = queue_hook(base + pool.spawn.rva, reinterpret_cast<void*>(&engine_spawn_entry),
                                reinterpret_cast<void**>(&original_engine_spawn));
    }
    if (!queued || MH_ApplyQueued() != MH_OK) {
        MH_Uninitialize();
        return refuse(result, hook_error, "a hook could not be enabled; every hook was removed");
    }
    running = {};
    running.base = base;
    running.build = &build;
    running.hooks_on = true;
    if (!apply_in_place_patches(requested)) {
        const bool restored = restore_in_place_patches();
        MH_Uninitialize();
        return refuse(result, hook_error, restored ? "engine code could not be patched; every change was put back"
                                                   : "engine code could not be patched, and a patch could not be put back");
    }
    arm_multiplayer_guard(base, build.multiplayer);
    if (defines) {
        tune_loaded_defines();
        running.defines_tuned = true;
    }
    result.started = requested;
    return result;
}

bool shut_down_features() noexcept {
    if (running.hooks_on) {
        if (MH_DisableHook(MH_ALL_HOOKS) != MH_OK) return false;
        running.hooks_on = false;
    }
    if (running.defines_tuned) {
        restore_tuned_defines();
        running.defines_tuned = false;
    }
    return restore_in_place_patches();
}

bool watch_for_multiplayer() noexcept {
    return start_multiplayer_latch({&read_session, &leave_session_to_the_engine, nullptr});
}

LinuxStartResult start_in_game(StartChoice choice, const char* named_features) noexcept {
    LinuxStartResult result;
    failure_note = &record_failure;
    const BuildAdapter* build = supported_host();
    result.build = build;
    if (!build) return refuse(result, unsupported_build, "no Linux release covers this game build");
    FeatureSet requested{build->stable_features, build->stable_features2};
    if (choice == StartChoice::named) {
        char unknown[64];
        if (!parse_feature_list(named_features, requested, unknown)) {
            char reason[240];
            std::snprintf(reason, sizeof reason, "STELLARIS_MT_FEATURES names an unknown feature: %s", unknown);
            return refuse(result, invalid_config, reason);
        }
    } else if (stable_start_refusal(build) != ok) {
        return refuse(result, unsupported_build, "this build has no stable feature set on Linux yet");
    }
    const HostImage& image = host_image();
    if (!image.base) return refuse(result, system_error, "the game's image was not found");
    ignore_dll_settings();
    result = start_features(image.base, *build, requested);
    if (result.status == ok && !watch_for_multiplayer()) {
        const bool restored = shut_down_features();
        return refuse(result, system_error, restored ? "the multiplayer watcher did not start; every change was put back"
                                                     : "the multiplayer watcher did not start, and a change could not be put back");
    }
    return result;
}

const char* status_text(std::uint32_t status) noexcept {
    switch (status) {
    case ok: return "ok";
    case invalid_config: return "invalid configuration";
    case unsupported_build: return "unsupported build";
    case modified_code: return "modified code";
    case hook_error: return "hook error";
    case already_initialized: return "already initialized";
    case system_error: return "system error";
    case multiplayer_session: return "multiplayer session";
    case unavailable_feature: return "unavailable feature";
    default: return "failed";
    }
}
}
