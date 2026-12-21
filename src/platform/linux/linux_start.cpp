#include "platform/linux/linux_start.hpp"
#include "MinHook.h"
#include "build_guard.hpp"
#include "define_tuning.hpp"
#include "dll_files.hpp"
#include "engine_task_threads.hpp"
#include "render_cap.hpp"
#include "feature_names.hpp"
#include "flag_scan.hpp"
#include "platform/linux/host_image.hpp"
#include <cstdio>
#include <cstring>

namespace smt::platform {
namespace {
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
    if (defines) tune_loaded_defines();
    result.started = requested;
    return result;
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
    return start_features(image.base, *build, requested);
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
    case unavailable_feature: return "unavailable feature";
    default: return "failed";
    }
}
}
