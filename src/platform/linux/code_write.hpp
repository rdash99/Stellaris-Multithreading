#pragma once
#include <cstddef>

namespace smt::platform {
enum class CodeWriteMethod { protection_change, process_memory_file };

struct CodeWriteResult {
    bool written = false;
    CodeWriteMethod method = CodeWriteMethod::protection_change;
};

CodeWriteResult write_code(void* destination, const void* bytes, std::size_t size) noexcept;
}
