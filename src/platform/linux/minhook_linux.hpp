#pragma once
#include "platform/linux/thread_freeze.hpp"

namespace smt::platform {
void configure_hook_freeze(const FreezeOptions& options) noexcept;
FreezeStatus last_hook_freeze_status() noexcept;
std::size_t last_hook_freeze_skipped_threads() noexcept;
}
