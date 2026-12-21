#pragma once
#include "build_adapter.hpp"
#include "smt_api.hpp"
#include <cstdint>

namespace smt::platform {
inline constexpr FeatureSet linux_ported_features{define_tuning | render_cap | flag_simd | fleet_parallel_grain |
                                                       mega_afford_cache | tick_batch,
                                                   bit(Feature2::engine_task_threads) |
                                                       bit(Feature2::numeric_resource_amount)};

enum class StartChoice { stable, named };

struct LinuxStartResult {
    std::uint32_t status = ok;
    const BuildAdapter* build = nullptr;
    FeatureSet requested{};
    FeatureSet started{};
    char reason[240]{};
};

bool parse_feature_list(const char* text, FeatureSet& features, char (&unknown)[64]) noexcept;
LinuxStartResult start_features(unsigned char* base, const BuildAdapter& build, FeatureSet requested) noexcept;
bool shut_down_features() noexcept;
bool watch_for_multiplayer() noexcept;
LinuxStartResult start_in_game(StartChoice choice, const char* named_features) noexcept;
const char* status_text(std::uint32_t status) noexcept;
}
