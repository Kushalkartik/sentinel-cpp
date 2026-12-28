#pragma once

#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "sentinel/ir.hpp"

namespace sentinel {

struct CallGraphMetrics {
    std::size_t node_count = 0;
    std::size_t edge_count = 0;
    std::vector<std::vector<std::string>> cyclic_sccs;  // Tarjan SCCs with size > 1 or self-loop
};

// Directed call graph with Tarjan's Strongly Connected Components (O(V + E))
class CallGraph {
public:
    void add_node(const std::string& fn_name);
    void add_edge(const std::string& caller, const std::string& callee);
    CallGraphMetrics analyze_sccs() const;

private:
    std::unordered_map<std::string, std::vector<std::string>> adj_;
};

struct TaintOrigin {
    std::string root_param;
    std::vector<WitnessStep> trace;
};

struct TaintState {
    // var_name -> taint provenance chain
    std::unordered_map<std::string, TaintOrigin> tainted_vars;
    // Active dominating guards seen in the function
    std::unordered_set<int> active_guards;
    std::unordered_set<std::string> path_guarded_vars;
    std::unordered_set<std::string> shell_guarded_vars;
    bool has_auth_guard = false;
};

// Build CallGraph across all parsed files
CallGraph build_call_graph(const std::vector<FileIR>& files);

// Compute intra-procedural taint propagation and dominating guards for a function
TaintState propagate_taint_for_function(const FunctionIR& fn);

}  // namespace sentinel
