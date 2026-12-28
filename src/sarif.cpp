#include "sentinel/sarif.hpp"

#include <iomanip>
#include <sstream>
#include <unordered_set>

namespace sentinel {

std::string json_escape(const std::string& input) {
    std::ostringstream oss;
    for (unsigned char c : input) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    oss << static_cast<char>(c);
                }
        }
    }
    return oss.str();
}

std::string render_text_report(
    const std::vector<InvariantViolation>& violations,
    const CallGraphMetrics& graph_metrics,
    std::size_t files_scanned,
    double elapsed_ms) {
    std::ostringstream oss;
    oss << "=== Sentinel-CPP Formal Invariant Report ===\n";
    oss << "Files scanned : " << files_scanned << "\n";
    oss << "Call graph    : " << graph_metrics.node_count << " functions, "
        << graph_metrics.edge_count << " edges, "
        << graph_metrics.cyclic_sccs.size() << " cyclic SCC(s)\n";
    oss << "Elapsed       : " << std::fixed << std::setprecision(2) << elapsed_ms << " ms\n";
    oss << "Violations    : " << violations.size() << "\n";

    for (const auto& v : violations) {
        oss << "\n[" << v.rule_id << " | " << v.severity << "] " << v.rule_name
            << " (" << v.file_path << ":" << v.line << " in " << v.function_name << ")\n";
        oss << "  Message : " << v.message << "\n";
        oss << "  Backend : " << v.solver_backend << "\n";
        oss << "  Witness :\n";
        for (const auto& step : v.witness) {
            oss << "    L" << step.line << ": " << step.description << "\n";
        }
    }
    return oss.str();
}

std::string render_json_report(
    const std::vector<InvariantViolation>& violations,
    const CallGraphMetrics& graph_metrics,
    std::size_t files_scanned,
    double elapsed_ms) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"tool\": \"sentinel-cpp\",\n";
    oss << "  \"version\": \"0.2.0\",\n";
    oss << "  \"files_scanned\": " << files_scanned << ",\n";
    oss << "  \"elapsed_ms\": " << std::fixed << std::setprecision(2) << elapsed_ms << ",\n";
    oss << "  \"call_graph\": {\n";
    oss << "    \"nodes\": " << graph_metrics.node_count << ",\n";
    oss << "    \"edges\": " << graph_metrics.edge_count << ",\n";
    oss << "    \"cyclic_scc_count\": " << graph_metrics.cyclic_sccs.size() << "\n";
    oss << "  },\n";
    oss << "  \"violation_count\": " << violations.size() << ",\n";
    oss << "  \"violations\": [\n";
    for (std::size_t i = 0; i < violations.size(); ++i) {
        const auto& v = violations[i];
        oss << "    {\n";
        oss << "      \"rule_id\": \"" << json_escape(v.rule_id) << "\",\n";
        oss << "      \"rule_name\": \"" << json_escape(v.rule_name) << "\",\n";
        oss << "      \"severity\": \"" << json_escape(v.severity) << "\",\n";
        oss << "      \"file_path\": \"" << json_escape(v.file_path) << "\",\n";
        oss << "      \"function_name\": \"" << json_escape(v.function_name) << "\",\n";
        oss << "      \"line\": " << v.line << ",\n";
        oss << "      \"sink\": \"" << json_escape(v.sink) << "\",\n";
        oss << "      \"solver_backend\": \"" << json_escape(v.solver_backend) << "\",\n";
        oss << "      \"interprocedural\": " << (v.interprocedural ? "true" : "false") << ",\n";
        oss << "      \"message\": \"" << json_escape(v.message) << "\",\n";
        oss << "      \"witness\": [";
        for (std::size_t j = 0; j < v.witness.size(); ++j) {
            oss << "{\"line\": " << v.witness[j].line << ", \"description\": \""
                << json_escape(v.witness[j].description) << "\"}";
            if (j + 1 < v.witness.size()) oss << ", ";
        }
        oss << "]\n";
        oss << "    }" << (i + 1 < violations.size() ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

std::string render_sarif_report(const std::vector<InvariantViolation>& violations) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n";
    oss << "  \"version\": \"2.1.0\",\n";
    oss << "  \"runs\": [\n";
    oss << "    {\n";
    oss << "      \"tool\": {\n";
    oss << "        \"driver\": {\n";
    oss << "          \"name\": \"sentinel-cpp\",\n";
    oss << "          \"version\": \"0.2.0\",\n";
    oss << "          \"rules\": [\n";

    std::unordered_set<std::string> seen_rules;
    std::vector<std::pair<std::string, std::string>> unique_rules;
    for (const auto& v : violations) {
        if (seen_rules.insert(v.rule_id).second) {
            unique_rules.emplace_back(v.rule_id, v.rule_name);
        }
    }
    for (std::size_t i = 0; i < unique_rules.size(); ++i) {
        oss << "            {\"id\": \"" << json_escape(unique_rules[i].first)
            << "\", \"name\": \"" << json_escape(unique_rules[i].second) << "\"}"
            << (i + 1 < unique_rules.size() ? "," : "") << "\n";
    }

    oss << "          ]\n";
    oss << "        }\n";
    oss << "      },\n";
    oss << "      \"results\": [\n";

    for (std::size_t i = 0; i < violations.size(); ++i) {
        const auto& v = violations[i];
        oss << "        {\n";
        oss << "          \"ruleId\": \"" << json_escape(v.rule_id) << "\",\n";
        oss << "          \"level\": \"" << json_escape(v.severity) << "\",\n";
        oss << "          \"message\": {\"text\": \"" << json_escape(v.message) << "\"},\n";
        oss << "          \"locations\": [{\n";
        oss << "            \"physicalLocation\": {\n";
        oss << "              \"artifactLocation\": {\"uri\": \"" << json_escape(v.file_path) << "\"},\n";
        oss << "              \"region\": {\"startLine\": " << (v.line > 0 ? v.line : 1) << "}\n";
        oss << "            }\n";
        oss << "          }]\n";
        oss << "        }" << (i + 1 < violations.size() ? "," : "") << "\n";
    }

    oss << "      ]\n";
    oss << "    }\n";
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

}  // namespace sentinel
