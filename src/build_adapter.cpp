#include "build_adapter.hpp"
#if defined(_WIN32)
#include "adapters/build_adapters.generated.hpp"
#else
#include "adapters/build_adapters_linux.generated.hpp"
#endif
#include "build_guard.hpp"
#include <cstring>

namespace smt {
const BuildAdapter* find_build(const char* executable_sha256) noexcept {
    for(const auto* build:supported_builds)
        if(std::strcmp(build->executable_sha256,executable_sha256)==0) return build;
    return nullptr;
}
const BuildAdapter* find_build_id(const char* id) noexcept {
    for(const auto* build:supported_builds)
        if(std::strcmp(build->id,id)==0) return build;
    return nullptr;
}
FeatureSet release_feature_set() noexcept {
    FeatureSet set{};
    for(const auto* build:supported_builds) set|=FeatureSet{build->stable_features,build->stable_features2};
    return set;
}
bool routine_matches(const Routine& routine,const void* code,std::size_t available) noexcept {
    char hash[65];
    return routine.size && routine.size<=available && sha256_memory(code,routine.size,hash) &&
           std::strcmp(hash,routine.sha256)==0;
}
}
