#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unordered_set>
#include <vector>

#include "sentinel/cfg_graph.hpp"
#include "sentinel/mcp_server.hpp"
#include "sentinel/parser.hpp"
#include "sentinel/sarif.hpp"
#include "sentinel/solver.hpp"

namespace {

std::vector<sentinel::FileIR> collect_and_parse(const std::filesystem::path& target) {
    static const std::unordered_set<std::string> skip_dirs = {
        ".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist", ".oss_ephemeral_venv"
    };
    sentinel::PythonStructuralParser parser;
    std::vector<sentinel::FileIR> out;

    if (std::filesystem::is_regular_file(target)) {
        out.push_back(parser.parse_file(target));
        return out;
    }
    if (!std::filesystem::is_directory(target)) {
        return out;
    }

    std::error_code ec;
    for (auto it = std::filesystem::recursive_directory_iterator(target, ec);
         it != std::filesystem::recursive_directory_iterator();
         it.increment(ec)) {
        if (ec) continue;
        const auto& p = it->path();
        if (it->is_directory(ec) && skip_dirs.count(p.filename().string())) {
            it.disable_recursion_pending();
            continue;
        }
        if (it->is_regular_file(ec) && p.extension() == ".py") {
            auto rel = std::filesystem::relative(p, target, ec);
            std::string display = ec ? p.filename().generic_string() : rel.generic_string();
            out.push_back(parser.parse_file(p, display));
        }
    }
    return out;
}

void print_usage() {
    std::cout << "sentinel-cpp v0.1.0 — Fast C++20 Symbolic Security & Invariant Verifier\n"
              << "Usage:\n"
              << "  sentinel verify <file_or_dir> [--format text|json|sarif] [--out <path>]\n"
              << "  sentinel mcp\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    std::string cmd = argv[1];
    if (cmd == "mcp") {
        return sentinel::run_mcp_stdio_loop(std::cin, std::cout);
    }

    if (cmd == "verify") {
        if (argc < 3) {
            std::cerr << "Error: missing <file_or_dir>\n";
            return 1;
        }
        std::filesystem::path target = argv[2];
        std::string format = "text";
        std::string out_path;

        for (int i = 3; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--format" && i + 1 < argc) {
                format = argv[++i];
            } else if (arg == "--out" && i + 1 < argc) {
                out_path = argv[++i];
            }
        }

        if (!std::filesystem::exists(target)) {
            std::cerr << "Error: path does not exist: " << target.string() << "\n";
            return 2;
        }

        auto start = std::chrono::steady_clock::now();
        auto files = collect_and_parse(target);
        auto graph = sentinel::build_call_graph(files);
        auto metrics = graph.analyze_sccs();
        sentinel::SymbolicInvariantSolver solver;
        auto violations = solver.verify_files(files);
        double elapsed_ms =
            std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();

        std::string rendered;
        if (format == "json") {
            rendered = sentinel::render_json_report(violations, metrics, files.size(), elapsed_ms);
        } else if (format == "sarif") {
            rendered = sentinel::render_sarif_report(violations);
        } else {
            rendered = sentinel::render_text_report(violations, metrics, files.size(), elapsed_ms);
        }

        if (!out_path.empty()) {
            std::ofstream ofs(out_path, std::ios::binary);
            ofs << rendered;
        } else {
            std::cout << rendered;
        }
        return violations.empty() ? 0 : 10;
    }

    print_usage();
    return 1;
}
