#include "sentinel/solver.hpp"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

#include "sentinel/cfg_graph.hpp"

#ifdef SENTINEL_USE_Z3
#include <z3++.h>
#endif

namespace sentinel {
namespace {

bool check_unsat_violation(bool tainted, bool guard_satisfied, bool reaches_sink) {
#ifdef SENTINEL_USE_Z3
    z3::context ctx;
    z3::solver s(ctx);
    z3::expr e_tainted = ctx.bool_const("tainted");
    z3::expr e_guarded = ctx.bool_const("guard_satisfied");
    z3::expr e_sink = ctx.bool_const("reaches_sink");
    s.add(e_tainted == ctx.bool_val(tainted));
    s.add(e_guarded == ctx.bool_val(guard_satisfied));
    s.add(e_sink == ctx.bool_val(reaches_sink));
    s.add(e_tainted && !e_guarded && e_sink);
    return s.check() == z3::sat;
#else
    return tainted && !guard_satisfied && reaches_sink;
#endif
}

bool is_command_sink(const StatementIR& stmt) {
    if (stmt.callee == "os.system" || stmt.callee == "os.popen") return true;
    if ((stmt.callee == "subprocess.run" || stmt.callee == "subprocess.Popen" ||
         stmt.callee == "subprocess.call" || stmt.callee == "subprocess.check_output") &&
        stmt.has_shell_true) {
        return true;
    }
    return false;
}

bool is_deserialization_or_exec_sink(const StatementIR& stmt) {
    if (stmt.callee == "eval" || stmt.callee == "exec" ||
        stmt.callee == "pickle.loads" || stmt.callee == "pickle.load" ||
        stmt.callee == "yaml.unsafe_load") {
        return true;
    }
    if (stmt.callee == "yaml.load" && !stmt.has_safe_loader) return true;
    return false;
}

bool is_path_sink(const StatementIR& stmt) {
    return stmt.callee == "open" || stmt.callee == ".read_text" || stmt.callee == ".write_text" ||
           stmt.callee == ".unlink";
}

bool is_archive_sink(const StatementIR& stmt) {
    return (stmt.callee == ".extractall" || stmt.callee == "shutil.unpack_archive") &&
           !stmt.has_archive_safe_filter;
}

bool is_http_ssrf_sink(const StatementIR& stmt) {
    return stmt.callee == "requests.get" || stmt.callee == "requests.post" ||
           stmt.callee == "requests.request" || stmt.callee == "httpx.get" ||
           stmt.callee == "httpx.post" || stmt.callee == "httpx.request" ||
           stmt.callee == "urllib.request.urlopen" || stmt.callee == "urlopen";
}

bool looks_like_path_var(const std::string& name) {
    return name.find("path") != std::string::npos || name.find("file") != std::string::npos ||
           name.find("rel") != std::string::npos || name.find("target") != std::string::npos ||
           name.find("dir") != std::string::npos;
}

bool looks_like_url_var(const std::string& name) {
    return name.find("url") != std::string::npos || name.find("uri") != std::string::npos ||
           name.find("endpoint") != std::string::npos || name.find("target") != std::string::npos ||
           name.find("link") != std::string::npos;
}

// Inter-procedural function summary: maps parameter index -> direct sink violations reachable if that param is tainted
struct SinkSummary {
    std::size_t param_index = 0;
    std::string param_name;
    std::string rule_id;
    std::string rule_name;
    std::string severity;
    std::string callee_file;
    std::string callee_fn;
    std::size_t sink_line = 0;
    std::string sink;
    std::vector<WitnessStep> internal_steps;
};

struct FunctionSummary {
    std::vector<SinkSummary> param_sinks;
};

std::vector<InvariantViolation> analyze_function_single(
    const FileIR& file_ir,
    const FunctionIR& fn,
    const std::string& backend,
    const std::unordered_map<std::string, FunctionSummary>* summaries,
    FunctionSummary* out_summary) {
    std::vector<InvariantViolation> violations;
    if (fn.is_test_function || fn.is_dunder_proxy) return violations;

    std::unordered_map<std::string, TaintOrigin> tainted;
    std::unordered_map<std::string, std::size_t> param_index_map;
    std::unordered_set<std::string> path_guarded;
    std::unordered_set<std::string> shell_guarded;
    std::unordered_set<std::string> url_guarded;
    bool auth_guarded = false;

    for (const auto& dec : fn.decorators) {
        if (dec.find("auth") != std::string::npos || dec.find("permission") != std::string::npos ||
            dec.find("login_required") != std::string::npos) {
            auth_guarded = true;
        }
    }

    for (std::size_t idx = 0; idx < fn.params.size(); ++idx) {
        const auto& p = fn.params[idx];
        TaintOrigin origin;
        origin.root_param = p;
        origin.trace.push_back({fn.start_line, "Untrusted parameter '" + p + "' enters '" + fn.name + "'"});
        tainted[p] = std::move(origin);
        param_index_map[p] = idx;
    }

    // External trust boundary: either an explicit route/MCP tool OR standalone file (non-CLI helper)
    bool external_boundary = fn.is_route_or_handler || file_ir.has_network_framework;

    auto record_violation = [&](const std::string& rule_id,
                                const std::string& rule_name,
                                const std::string& severity,
                                std::size_t line,
                                const std::string& msg,
                                const std::string& sink,
                                const TaintOrigin* origin,
                                std::vector<WitnessStep> witness,
                                bool interproc,
                                bool emit_directly) {
        if (emit_directly) {
            violations.push_back({
                rule_id, rule_name, severity,
                file_ir.file_path, fn.name, line,
                msg, sink, backend, interproc, witness
            });
        }
        if (out_summary != nullptr && origin != nullptr) {
            auto pit = param_index_map.find(origin->root_param);
            if (pit != param_index_map.end()) {
                out_summary->param_sinks.push_back({
                    pit->second, origin->root_param, rule_id, rule_name, severity,
                    file_ir.file_path, fn.name, line, sink, std::move(witness)
                });
            }
        }
    };

    for (const auto& stmt : fn.statements) {
        if (stmt.kind == StmtKind::Guard) {
            if (stmt.guard_kind == GuardKind::PathContainment) {
                for (const auto& v : stmt.guarded_vars) path_guarded.insert(v);
            } else if (stmt.guard_kind == GuardKind::ShellAllowlist) {
                for (const auto& v : stmt.guarded_vars) shell_guarded.insert(v);
            } else if (stmt.guard_kind == GuardKind::UrlAllowlist) {
                for (const auto& v : stmt.guarded_vars) url_guarded.insert(v);
            } else if (stmt.guard_kind == GuardKind::AuthPermission) {
                auth_guarded = true;
            }
            continue;
        }

        const TaintOrigin* active_taint = nullptr;
        std::string active_var;
        for (const auto& ref : stmt.referenced_vars) {
            auto it = tainted.find(ref);
            if (it != tainted.end()) {
                active_taint = &it->second;
                active_var = ref;
                break;
            }
        }

        auto is_db_conn_var = [](const std::string& v) {
            return v == "conn" || v == "connection" || v == "cursor" || v == "cur" ||
                   v == "db" || v == "session" || v == "engine" || v == "tx";
        };
        bool is_private_helper = (!fn.name.empty() && fn.name[0] == '_' && !fn.is_route_or_handler);

        // INV-001: Tainted Command Execution (always dangerous)
        if (is_command_sink(stmt) && active_taint != nullptr) {
            bool guarded = shell_guarded.count(active_var) > 0;
            if (check_unsat_violation(true, guarded, true)) {
                auto w = active_taint->trace;
                w.push_back({stmt.line, "Tainted '" + active_var + "' reaches unguarded shell sink '" + stmt.callee + "'"});
                record_violation(
                    "INV-001", "TaintedCommandExecution", "error", stmt.line,
                    "Untrusted parameter '" + active_taint->root_param + "' reaches shell execution sink '" + stmt.callee + "' without allowlist/quoting guard.",
                    stmt.callee, active_taint, std::move(w), false, true);
            }
        }

        // INV-002: Path Traversal Escape
        // Precision rule: record into inter-procedural summary for helpers; emit directly ONLY on external trust boundaries
        // (excluding private _-prefixed non-route helpers) OR when the function explicitly constructs a child path via `base / rel`.
        if (is_path_sink(stmt) && active_taint != nullptr) {
            bool guarded = path_guarded.count(active_var) > 0 || !path_guarded.empty();
            bool path_ctx = looks_like_path_var(active_var) || looks_like_path_var(active_taint->root_param);
            bool has_join_or_resolve = false;
            for (const auto& s : fn.statements) {
                if (s.line <= stmt.line &&
                    (s.raw_text.find(" / ") != std::string::npos || s.raw_text.find("os.path.join") != std::string::npos)) {
                    has_join_or_resolve = true;
                    break;
                }
            }
            if (path_ctx && check_unsat_violation(true, guarded, true)) {
                auto w = active_taint->trace;
                w.push_back({stmt.line, "Tainted path '" + active_var + "' reaches '" + stmt.callee + "' with NO dominating containment guard"});
                bool emit_now = (!is_private_helper && external_boundary) || has_join_or_resolve;
                record_violation(
                    "INV-002", "PathTraversalEscape", "error", stmt.line,
                    "Untrusted path '" + active_taint->root_param + "' reaches filesystem sink '" + stmt.callee + "' without verifying containment under base directory.",
                    stmt.callee, active_taint, std::move(w), false, emit_now);
            }
        }

        // INV-003: Dynamic SQL Injection (skip DB connection/cursor receiver objects)
        if (stmt.callee == ".execute" && stmt.has_dynamic_sql) {
            const TaintOrigin* sql_taint = nullptr;
            std::string sql_var;
            for (const auto& ref : stmt.referenced_vars) {
                if (is_db_conn_var(ref)) continue;
                auto it = tainted.find(ref);
                if (it != tainted.end() && !is_db_conn_var(it->second.root_param)) {
                    sql_taint = &it->second;
                    sql_var = ref;
                    break;
                }
            }
            if (sql_taint != nullptr && check_unsat_violation(true, false, true)) {
                auto w = sql_taint->trace;
                w.push_back({stmt.line, "Tainted '" + sql_var + "' interpolated into dynamic SQL query in '.execute()'"});
                record_violation(
                    "INV-003", "DynamicSQLInjection", "error", stmt.line,
                    "Untrusted parameter '" + sql_taint->root_param + "' is dynamically formatted into SQL '.execute()'.",
                    ".execute", sql_taint, std::move(w), false, true);
            }
        }

        // INV-004: Unsafe Deserialization / Code Execution
        if (is_deserialization_or_exec_sink(stmt) && active_taint != nullptr) {
            if (check_unsat_violation(true, false, true)) {
                auto w = active_taint->trace;
                w.push_back({stmt.line, "Tainted '" + active_var + "' reaches unsafe sink '" + stmt.callee + "'"});
                record_violation(
                    "INV-004", "UnsafeDeserializationOrExec", "error", stmt.line,
                    "Untrusted parameter '" + active_taint->root_param + "' flows into unsafe sink '" + stmt.callee + "'.",
                    stmt.callee, active_taint, std::move(w), false, true);
            }
        }

        // INV-005: Missing Auth Guard on Privileged External Route/Handler Mutation
        if (fn.is_route_or_handler && stmt.is_state_mutation) {
            if (check_unsat_violation(true, auth_guarded, true)) {
                std::vector<WitnessStep> w = {
                    {fn.start_line, "External handler/route '" + fn.name + "' entered without auth/permission decorator"},
                    {stmt.line, "Destructive state mutation executes with NO dominating auth/permission guard"}
                };
                record_violation(
                    "INV-005", "MissingAuthGuardOnMutation", "warning", stmt.line,
                    "Route/handler '" + fn.name + "' performs state mutation without a dominating authentication/authorization check.",
                    stmt.callee.empty() ? "state_mutation" : stmt.callee, nullptr, std::move(w), false, true);
            }
        }

        // INV-006: Archive Slip (Zip-Slip / Tar-Slip)
        if (is_archive_sink(stmt) && active_taint != nullptr) {
            bool guarded = !path_guarded.empty();
            if (check_unsat_violation(true, guarded, true)) {
                auto w = active_taint->trace;
                w.push_back({stmt.line, "Archive extraction '" + stmt.callee + "' called without filter='data' or member path containment check"});
                record_violation(
                    "INV-006", "ArchiveSlipExtraction", "error", stmt.line,
                    "Untrusted archive '" + active_taint->root_param + "' extracted via '" + stmt.callee + "' without Zip-Slip/Tar-Slip path containment guard.",
                    stmt.callee, active_taint, std::move(w), false, true);
            }
        }

        // INV-007: SSRF (Untrusted URL into Outbound HTTP Sink on External Boundary)
        if (is_http_ssrf_sink(stmt) && active_taint != nullptr && external_boundary) {
            bool guarded = url_guarded.count(active_var) > 0 || !url_guarded.empty();
            bool url_ctx = looks_like_url_var(active_var) || looks_like_url_var(active_taint->root_param);
            if (url_ctx && check_unsat_violation(true, guarded, true)) {
                auto w = active_taint->trace;
                w.push_back({stmt.line, "Untrusted URL '" + active_var + "' reaches outbound HTTP sink '" + stmt.callee + "' with NO host/IP allowlist guard"});
                record_violation(
                    "INV-007", "ServerSideRequestForgery", "error", stmt.line,
                    "Untrusted URL parameter '" + active_taint->root_param + "' reaches outbound HTTP request '" + stmt.callee + "' without scheme/host/IP validation.",
                    stmt.callee, active_taint, std::move(w), false, !is_private_helper);
            }
        }

        // Inter-procedural check: if this statement calls a helper function whose summary maps param_idx -> unguarded sink
        if (summaries != nullptr && external_boundary) {
            for (const auto& [callee_name, arg_vars] : stmt.user_calls) {
                if (callee_name == fn.name) continue;
                auto sit = summaries->find(callee_name);
                if (sit == summaries->end()) continue;
                for (const auto& sink_sum : sit->second.param_sinks) {
                    if (sink_sum.param_index >= arg_vars.size()) continue;
                    const std::string& passed_var = arg_vars[sink_sum.param_index];
                    auto tit = tainted.find(passed_var);
                    if (tit == tainted.end()) continue;

                    // Check if caller already applied the relevant dominating guard before calling helper
                    bool caller_guarded = false;
                    if (sink_sum.rule_id == "INV-001" && shell_guarded.count(passed_var)) caller_guarded = true;
                    if (sink_sum.rule_id == "INV-002" && (path_guarded.count(passed_var) || !path_guarded.empty())) caller_guarded = true;
                    if (sink_sum.rule_id == "INV-007" && (url_guarded.count(passed_var) || !url_guarded.empty())) caller_guarded = true;

                    if (check_unsat_violation(true, caller_guarded, true)) {
                        auto w = tit->second.trace;
                        w.push_back({stmt.line, "Inter-procedural call: passes tainted '" + passed_var + "' into helper '" + callee_name + "' (param '" + sink_sum.param_name + "')"});
                        for (const auto& step : sink_sum.internal_steps) {
                            w.push_back({step.line, "[" + sink_sum.callee_file + ":" + sink_sum.callee_fn + "] " + step.description});
                        }
                        violations.push_back({
                            sink_sum.rule_id, sink_sum.rule_name, sink_sum.severity,
                            file_ir.file_path, fn.name, stmt.line,
                            "Inter-procedural flow: untrusted '" + tit->second.root_param + "' in '" + fn.name +
                                "' flows into helper '" + callee_name + "' (" + sink_sum.callee_file + ":" +
                                std::to_string(sink_sum.sink_line) + ") reaching unguarded sink '" + sink_sum.sink + "'.",
                            sink_sum.sink, backend, true, std::move(w)
                        });
                    }
                }
            }
        }

        // Propagate taint across assignment
        if (stmt.kind == StmtKind::Assign && !stmt.assign_target.empty() && active_taint != nullptr) {
            TaintOrigin next = *active_taint;
            next.trace.push_back({stmt.line, "Taint propagates '" + active_var + "' -> '" + stmt.assign_target + "'"});
            tainted[stmt.assign_target] = std::move(next);
            if (path_guarded.count(active_var)) path_guarded.insert(stmt.assign_target);
            if (shell_guarded.count(active_var)) shell_guarded.insert(stmt.assign_target);
            if (url_guarded.count(active_var)) url_guarded.insert(stmt.assign_target);
        }
    }

    return violations;
}

}  // namespace

std::string SymbolicInvariantSolver::backend_name() const {
#ifdef SENTINEL_USE_Z3
    return "z3-smt";
#else
    return "symbolic-interproc-v2";
#endif
}

std::vector<InvariantViolation> SymbolicInvariantSolver::verify_file(const FileIR& file_ir) const {
    return verify_files({file_ir});
}

std::vector<InvariantViolation> SymbolicInvariantSolver::verify_files(const std::vector<FileIR>& files) const {
    const std::string backend = backend_name();

    // Pass 1: Build per-function taint-to-sink summaries across all production files
    std::unordered_map<std::string, FunctionSummary> summaries;
    for (const auto& f : files) {
        if (f.is_test_file || f.is_non_prod_file) continue;
        for (const auto& fn : f.functions) {
            FunctionSummary sum;
            analyze_function_single(f, fn, backend, nullptr, &sum);
            if (!sum.param_sinks.empty()) {
                summaries[fn.name] = std::move(sum);
            }
        }
    }

    // Pass 2: Verify all functions with inter-procedural summaries enabled + deduplicate
    std::vector<InvariantViolation> all;
    std::unordered_set<std::string> dedup;
    for (const auto& f : files) {
        if (f.is_test_file || f.is_non_prod_file) continue;
        for (const auto& fn : f.functions) {
            auto found = analyze_function_single(f, fn, backend, &summaries, nullptr);
            for (auto& v : found) {
                std::string key = v.rule_id + "|" + v.file_path + "|" + v.function_name + "|" + std::to_string(v.line);
                if (dedup.insert(key).second) {
                    all.push_back(std::move(v));
                }
            }
        }
    }
    return all;
}

}  // namespace sentinel
