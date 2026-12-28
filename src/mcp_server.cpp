#include "sentinel/mcp_server.hpp"

#include <chrono>
#include <filesystem>
#include <unordered_set>
#include <vector>

#include "sentinel/cfg_graph.hpp"
#include "sentinel/parser.hpp"
#include "sentinel/sarif.hpp"
#include "sentinel/solver.hpp"

namespace sentinel {
namespace {

std::string extract_json_string_field(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    auto pos = json.find(needle);
    if (pos == std::string::npos) return "";
    auto colon = json.find(':', pos + needle.size());
    if (colon == std::string::npos) return "";
    auto first_q = json.find('"', colon + 1);
    if (first_q == std::string::npos) return "";
    std::string out;
    for (std::size_t i = first_q + 1; i < json.size(); ++i) {
        if (json[i] == '\\' && i + 1 < json.size()) {
            char next = json[++i];
            if (next == 'n') out.push_back('\n');
            else if (next == 't') out.push_back('\t');
            else out.push_back(next);
        } else if (json[i] == '"') {
            break;
        } else {
            out.push_back(json[i]);
        }
    }
    return out;
}

std::string extract_json_id(const std::string& json) {
    auto pos = json.find("\"id\"");
    if (pos == std::string::npos) return "null";
    auto colon = json.find(':', pos + 4);
    if (colon == std::string::npos) return "null";
    std::size_t i = colon + 1;
    while (i < json.size() && (json[i] == ' ' || json[i] == '\t')) ++i;
    if (i >= json.size()) return "null";
    if (json[i] == '"') {
        std::size_t end = json.find('"', i + 1);
        return (end != std::string::npos) ? json.substr(i, end - i + 1) : "null";
    }
    std::size_t j = i;
    while (j < json.size() && (std::isdigit(static_cast<unsigned char>(json[j])) || json[j] == '-')) ++j;
    return (j > i) ? json.substr(i, j - i) : "null";
}

std::vector<FileIR> parse_target_path(const std::filesystem::path& target) {
    static const std::unordered_set<std::string> skip = {
        ".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist", ".oss_ephemeral_venv"
    };
    PythonStructuralParser parser;
    std::vector<FileIR> files;
    if (std::filesystem::is_regular_file(target)) {
        files.push_back(parser.parse_file(target));
        return files;
    }
    if (!std::filesystem::is_directory(target)) {
        return files;
    }
    std::error_code ec;
    for (auto it = std::filesystem::recursive_directory_iterator(target, ec);
         it != std::filesystem::recursive_directory_iterator();
         it.increment(ec)) {
        if (ec) continue;
        const auto& p = it->path();
        if (it->is_directory(ec) && skip.count(p.filename().string())) {
            it.disable_recursion_pending();
            continue;
        }
        if (it->is_regular_file(ec) && p.extension() == ".py") {
            auto rel = std::filesystem::relative(p, target, ec);
            std::string display = ec ? p.filename().generic_string() : rel.generic_string();
            files.push_back(parser.parse_file(p, display));
        }
    }
    return files;
}

}  // namespace

std::string handle_mcp_request(const std::string& json_line) {
    std::string id = extract_json_id(json_line);
    std::string method = extract_json_string_field(json_line, "method");

    if (method == "initialize") {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
               ",\"result\":{\"protocolVersion\":\"2024-11-05\","
               "\"capabilities\":{\"tools\":{}},"
               "\"serverInfo\":{\"name\":\"sentinel-cpp\",\"version\":\"0.1.0\"}}}";
    }

    if (method == "tools/list") {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
               ",\"result\":{\"tools\":[{"
               "\"name\":\"verify_path\","
               "\"description\":\"Run deterministic C++20 symbolic security invariant verification on a Python file or directory.\","
               "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}"
               "}]}}";
    }

    if (method == "tools/call") {
        std::string target_path = extract_json_string_field(json_line, "path");
        auto start = std::chrono::steady_clock::now();
        auto files = parse_target_path(std::filesystem::path(target_path));
        auto cg = build_call_graph(files);
        auto metrics = cg.analyze_sccs();
        SymbolicInvariantSolver solver;
        auto violations = solver.verify_files(files);
        double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();

        std::string report = render_json_report(violations, metrics, files.size(), ms);
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
               ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + json_escape(report) + "\"}]}}";
    }

    return "{\"jsonrpc\":\"2.0\",\"id\":" + id +
           ",\"error\":{\"code\":-32601,\"message\":\"Method not found: " + json_escape(method) + "\"}}";
}

int run_mcp_stdio_loop(std::istream& in, std::ostream& out) {
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::string resp = handle_mcp_request(line);
        out << resp << "\n" << std::flush;
    }
    return 0;
}

}  // namespace sentinel
