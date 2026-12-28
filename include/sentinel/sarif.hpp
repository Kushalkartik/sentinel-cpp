#pragma once

#include <string>
#include <vector>

#include "sentinel/cfg_graph.hpp"
#include "sentinel/ir.hpp"

namespace sentinel {

std::string json_escape(const std::string& input);

// Render human-readable terminal report with concrete witness traces
std::string render_text_report(
    const std::vector<InvariantViolation>& violations,
    const CallGraphMetrics& graph_metrics,
    std::size_t files_scanned,
    double elapsed_ms);

// Render structured JSON report (consumed by oss-engine and MCP tools)
std::string render_json_report(
    const std::vector<InvariantViolation>& violations,
    const CallGraphMetrics& graph_metrics,
    std::size_t files_scanned,
    double elapsed_ms);

// Render official SARIF 2.1.0 JSON (compatible with GitHub Code Scanning / CodeQL UI)
std::string render_sarif_report(const std::vector<InvariantViolation>& violations);

}  // namespace sentinel
