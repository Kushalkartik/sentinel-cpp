#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace sentinel {

enum class StmtKind {
    Assign,
    Call,
    Guard,
    Return,
    Other
};

enum class GuardKind {
    None,
    PathContainment,   // resolve() + is_relative_to / parents / commonpath / startswith
    ShellAllowlist,    // shlex.quote / allowlist / validated enum
    AuthPermission,    // auth / role / permission / owner / require_auth check
    SafeLoader,        // SafeLoader / safe_load
    UrlAllowlist,      // urlparse + allowed_hosts / scheme allowlist / ip_address check
    ArchiveFilter      // filter="data" or member path validation before extractall
};

struct StatementIR {
    std::size_t line = 0;
    int indent = 0;
    StmtKind kind = StmtKind::Other;
    std::string raw_text;

    // For Assign: target = rhs_expr
    std::string assign_target;
    std::vector<std::string> referenced_vars;

    // For Call: tracked sink callee + user-function calls on this line
    std::string callee;
    std::vector<std::pair<std::string, std::vector<std::string>>> user_calls;  // (fn_name, arg_identifiers)

    bool has_shell_true = false;
    bool has_dynamic_sql = false;
    bool has_safe_loader = false;
    bool has_archive_safe_filter = false;
    bool is_state_mutation = false;

    // For Guard: dominating security check
    GuardKind guard_kind = GuardKind::None;
    std::vector<std::string> guarded_vars;
};

struct FunctionIR {
    std::string name;
    std::string file_path;
    std::size_t start_line = 0;
    std::size_t end_line = 0;
    std::vector<std::string> params;
    std::vector<std::string> decorators;
    std::vector<StatementIR> statements;
    bool is_test_function = false;
    bool is_dunder_proxy = false;
    bool is_route_or_handler = false;   // External trust boundary: HTTP route, MCP tool, webhook, RPC
};

struct FileIR {
    std::string file_path;
    std::size_t total_lines = 0;
    bool is_test_file = false;
    bool is_non_prod_file = false;      // examples/, docs/, scripts/, benchmarks/, demo/
    bool has_network_framework = false; // fastapi, flask, starlette, aiohttp, mcp, django, tornado
    std::vector<std::string> imports;
    std::vector<FunctionIR> functions;
};

struct WitnessStep {
    std::size_t line = 0;
    std::string description;
};

struct InvariantViolation {
    std::string rule_id;        // INV-001 .. INV-007
    std::string rule_name;
    std::string severity;       // "error" | "warning"
    std::string file_path;
    std::string function_name;
    std::size_t line = 0;
    std::string message;
    std::string sink;
    std::string solver_backend; // "symbolic-interproc-v2" or "z3-smt"
    bool interprocedural = false;
    std::vector<WitnessStep> witness;
};

}  // namespace sentinel
