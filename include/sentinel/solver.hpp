#pragma once

#include <vector>

#include "sentinel/ir.hpp"

namespace sentinel {

// Formal invariant verifier interface (symbolic-guard-v1 built in; compile with -DSENTINEL_ENABLE_Z3=ON for Z3 SMT)
class ISolver {
public:
    virtual ~ISolver() = default;
    virtual std::string backend_name() const = 0;
    virtual std::vector<InvariantViolation> verify_file(const FileIR& file_ir) const = 0;
};

class SymbolicInvariantSolver final : public ISolver {
public:
    std::string backend_name() const override;
    std::vector<InvariantViolation> verify_file(const FileIR& file_ir) const override;
    std::vector<InvariantViolation> verify_files(const std::vector<FileIR>& files) const;
};

}  // namespace sentinel
