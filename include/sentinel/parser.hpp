#pragma once

#include <filesystem>
#include <string>
#include <string_view>

#include "sentinel/ir.hpp"

namespace sentinel {

// Pluggable parser interface (structural Python parser now; drop-in tree-sitter C API adapter ready).
class IParser {
public:
    virtual ~IParser() = default;
    virtual FileIR parse_source(std::string_view file_path, std::string_view source) const = 0;
};

class PythonStructuralParser final : public IParser {
public:
    FileIR parse_source(std::string_view file_path, std::string_view source) const override;
    FileIR parse_file(const std::filesystem::path& path, std::string_view display_path = "") const;
};

}  // namespace sentinel
