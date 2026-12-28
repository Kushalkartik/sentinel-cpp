#include "sentinel/cfg_graph.hpp"

#include <algorithm>
#include <functional>
#include <stack>

namespace sentinel {

void CallGraph::add_node(const std::string& fn_name) {
    adj_.try_emplace(fn_name);
}

void CallGraph::add_edge(const std::string& caller, const std::string& callee) {
    adj_[caller].push_back(callee);
    adj_.try_emplace(callee);
}

CallGraphMetrics CallGraph::analyze_sccs() const {
    CallGraphMetrics metrics;
    metrics.node_count = adj_.size();

    std::unordered_map<std::string, int> index_map;
    std::unordered_map<std::string, int> lowlink;
    std::unordered_set<std::string> on_stack;
    std::stack<std::string> st;
    int current_index = 0;

    for (const auto& [u, nbrs] : adj_) {
        metrics.edge_count += nbrs.size();
    }

    std::function<void(const std::string&)> strongconnect = [&](const std::string& v) {
        index_map[v] = current_index;
        lowlink[v] = current_index;
        ++current_index;
        st.push(v);
        on_stack.insert(v);

        auto it = adj_.find(v);
        if (it != adj_.end()) {
            for (const auto& w : it->second) {
                if (!index_map.count(w)) {
                    strongconnect(w);
                    lowlink[v] = std::min(lowlink[v], lowlink[w]);
                } else if (on_stack.count(w)) {
                    lowlink[v] = std::min(lowlink[v], index_map[w]);
                }
            }
        }

        if (lowlink[v] == index_map[v]) {
            std::vector<std::string> comp;
            while (true) {
                std::string w = st.top();
                st.pop();
                on_stack.erase(w);
                comp.push_back(w);
                if (w == v) break;
            }
            bool is_self_loop = false;
            if (comp.size() == 1 && it != adj_.end()) {
                is_self_loop = std::find(it->second.begin(), it->second.end(), v) != it->second.end();
            }
            if (comp.size() > 1 || is_self_loop) {
                std::sort(comp.begin(), comp.end());
                metrics.cyclic_sccs.push_back(std::move(comp));
            }
        }
    };

    for (const auto& [node, _] : adj_) {
        if (!index_map.count(node)) {
            strongconnect(node);
        }
    }
    return metrics;
}

CallGraph build_call_graph(const std::vector<FileIR>& files) {
    CallGraph graph;
    std::unordered_set<std::string> defined_fns;
    for (const auto& f : files) {
        for (const auto& fn : f.functions) {
            defined_fns.insert(fn.name);
            graph.add_node(fn.name);
        }
    }
    for (const auto& f : files) {
        for (const auto& fn : f.functions) {
            for (const auto& stmt : fn.statements) {
                for (const auto& id : stmt.referenced_vars) {
                    if (defined_fns.count(id)) {
                        graph.add_edge(fn.name, id);
                    }
                }
            }
        }
    }
    return graph;
}

TaintState propagate_taint_for_function(const FunctionIR& fn) {
    TaintState state;
    for (const auto& p : fn.params) {
        TaintOrigin origin;
        origin.root_param = p;
        origin.trace.push_back({fn.start_line, "Untrusted parameter '" + p + "' enters function '" + fn.name + "'"});
        state.tainted_vars[p] = std::move(origin);
    }

    for (const auto& stmt : fn.statements) {
        if (stmt.kind == StmtKind::Guard) {
            state.active_guards.insert(static_cast<int>(stmt.guard_kind));
            if (stmt.guard_kind == GuardKind::PathContainment) {
                for (const auto& v : stmt.guarded_vars) state.path_guarded_vars.insert(v);
            } else if (stmt.guard_kind == GuardKind::ShellAllowlist) {
                for (const auto& v : stmt.guarded_vars) state.shell_guarded_vars.insert(v);
            } else if (stmt.guard_kind == GuardKind::AuthPermission) {
                state.has_auth_guard = true;
            }
            continue;
        }

        if (stmt.kind == StmtKind::Assign && !stmt.assign_target.empty()) {
            // Propagate taint if any RHS identifier is tainted
            for (const auto& ref : stmt.referenced_vars) {
                auto it = state.tainted_vars.find(ref);
                if (it != state.tainted_vars.end()) {
                    TaintOrigin next = it->second;
                    next.trace.push_back({stmt.line, "Taint flows '" + ref + "' -> '" + stmt.assign_target + "'"});
                    state.tainted_vars[stmt.assign_target] = std::move(next);
                    if (state.path_guarded_vars.count(ref)) {
                        state.path_guarded_vars.insert(stmt.assign_target);
                    }
                    if (state.shell_guarded_vars.count(ref)) {
                        state.shell_guarded_vars.insert(stmt.assign_target);
                    }
                    break;
                }
            }
        }
    }
    return state;
}

}  // namespace sentinel
