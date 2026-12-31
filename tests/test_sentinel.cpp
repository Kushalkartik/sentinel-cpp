#include <cassert>
#include <iostream>
#include <string>

#include "sentinel/cfg_graph.hpp"
#include "sentinel/mcp_server.hpp"
#include "sentinel/parser.hpp"
#include "sentinel/sarif.hpp"
#include "sentinel/solver.hpp"

namespace {

void test_inv001_command_injection_buggy_vs_guarded() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
import subprocess

def run_user_cmd(user_cmd: str):
    cmd = "echo " + user_cmd
    subprocess.run(cmd, shell=True)
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/shell.py", buggy));
    assert(v_buggy.size() == 1);
    assert(v_buggy[0].rule_id == "INV-001");
    assert(v_buggy[0].witness.size() >= 3);

    const std::string fixed = R"(
import shlex
import subprocess

def run_user_cmd(user_cmd: str):
    safe_cmd = shlex.quote(user_cmd)
    subprocess.run(safe_cmd, shell=True)
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/shell.py", fixed));
    assert(v_fixed.empty());
    std::cout << "[PASS] INV-001 TaintedCommandExecution\n";
}

void test_inv002_path_traversal_buggy_vs_guarded() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
from pathlib import Path

def read_doc(base_dir: Path, rel_path: str):
    target_path = (base_dir / rel_path).resolve()
    return target_path.read_text()
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/files.py", buggy));
    assert(v_buggy.size() == 1);
    assert(v_buggy[0].rule_id == "INV-002");

    const std::string fixed = R"(
from pathlib import Path

def read_doc(base_dir: Path, rel_path: str):
    root = base_dir.resolve()
    target_path = (root / rel_path).resolve()
    if root not in target_path.parents:
        raise ValueError("escape")
    return target_path.read_text()
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/files.py", fixed));
    assert(v_fixed.empty());
    std::cout << "[PASS] INV-002 PathTraversalEscape\n";
}

void test_inv003_dynamic_sql_buggy_vs_parameterized() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
def find_user(cur, username: str):
    cur.execute(f"SELECT * FROM users WHERE name = '{username}'")
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/db.py", buggy));
    assert(v_buggy.size() == 1);
    assert(v_buggy[0].rule_id == "INV-003");

    const std::string fixed = R"(
def find_user(cur, username: str):
    cur.execute("SELECT * FROM users WHERE name = ?", (username,))
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/db.py", fixed));
    assert(v_fixed.empty());
    std::cout << "[PASS] INV-003 DynamicSQLInjection\n";
}

void test_inv004_unsafe_deserialization() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
import yaml

def parse_cfg(raw_blob: str):
    return yaml.load(raw_blob)
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/cfg.py", buggy));
    assert(v_buggy.size() == 1);
    assert(v_buggy[0].rule_id == "INV-004");

    const std::string fixed = R"(
import yaml

def parse_cfg(raw_blob: str):
    return yaml.load(raw_blob, Loader=yaml.SafeLoader)
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/cfg.py", fixed));
    assert(v_fixed.empty());
    std::cout << "[PASS] INV-004 UnsafeDeserializationOrExec\n";
}

void test_inv005_missing_auth_guard() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
import os
from fastapi import FastAPI

@app.delete("/files")
def delete_file(file_id: str):
    os.unlink(file_id)
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/routes.py", buggy));
    bool found_inv005 = false;
    for (const auto& v : v_buggy) {
        if (v.rule_id == "INV-005") found_inv005 = true;
    }
    assert(found_inv005);

    const std::string fixed = R"(
import os
from fastapi import FastAPI

@app.delete("/files")
@require_auth
def delete_file(file_id: str):
    os.unlink(file_id)
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/routes.py", fixed));
    bool still_inv005 = false;
    for (const auto& v : v_fixed) {
        if (v.rule_id == "INV-005") still_inv005 = true;
    }
    assert(!still_inv005);
    std::cout << "[PASS] INV-005 MissingAuthGuardOnMutation\n";
}

void test_inv006_archive_zip_slip() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
import tarfile

def unpack_upload(archive_path: str, dest: str):
    with tarfile.open(archive_path) as tf:
        tf.extractall(dest)
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/unpack.py", buggy));
    assert(v_buggy.size() == 1);
    assert(v_buggy[0].rule_id == "INV-006");

    const std::string fixed = R"(
import tarfile

def unpack_upload(archive_path: str, dest: str):
    with tarfile.open(archive_path) as tf:
        tf.extractall(dest, filter="data")
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/unpack.py", fixed));
    assert(v_fixed.empty());
    std::cout << "[PASS] INV-006 ArchiveSlipExtraction (Zip-Slip / Tar-Slip)\n";
}

void test_inv007_ssrf_buggy_vs_guarded() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    const std::string buggy = R"(
import requests
from fastapi import FastAPI

@app.get("/fetch")
def fetch_preview(target_url: str):
    return requests.get(target_url).text
)";
    auto v_buggy = solver.verify_file(parser.parse_source("app/fetch.py", buggy));
    assert(v_buggy.size() == 1);
    assert(v_buggy[0].rule_id == "INV-007");

    const std::string fixed = R"(
import requests
from fastapi import FastAPI

@app.get("/fetch")
def fetch_preview(target_url: str):
    if not validate_url(target_url):
        raise ValueError("blocked")
    return requests.get(target_url).text
)";
    auto v_fixed = solver.verify_file(parser.parse_source("app/fetch.py", fixed));
    assert(v_fixed.empty());
    std::cout << "[PASS] INV-007 ServerSideRequestForgery\n";
}

void test_interprocedural_cross_file_taint() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    // Helper in storage.py opens whatever path is passed (not an external boundary by itself)
    const std::string helper_file = R"(
def _read_internal(file_path: str):
    with open(file_path) as fh:
        return fh.read()
)";
    // MCP tool handler in server.py passes untrusted path into helper without a containment guard
    const std::string server_file = R"(
from mcp.server.fastmcp import FastMCP
from storage import _read_internal

@mcp.tool()
def read_workspace_file(user_file: str):
    return _read_internal(user_file)
)";

    auto ir_helper = parser.parse_source("app/storage.py", helper_file);
    auto ir_server = parser.parse_source("app/server.py", server_file);
    auto violations = solver.verify_files({ir_helper, ir_server});

    bool found_interproc = false;
    for (const auto& v : violations) {
        if (v.rule_id == "INV-002" && v.interprocedural && v.function_name == "read_workspace_file") {
            found_interproc = true;
            assert(v.witness.size() >= 3);
        }
    }
    assert(found_interproc);

    // Now guard in server.py BEFORE calling helper -> 0 violations!
    const std::string server_guarded = R"(
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from storage import _read_internal

@mcp.tool()
def read_workspace_file(user_file: str):
    p = Path(user_file).resolve()
    if not p.is_relative_to(ROOT):
        raise ValueError("blocked")
    return _read_internal(p)
)";
    auto ir_server_ok = parser.parse_source("app/server.py", server_guarded);
    auto v_ok = solver.verify_files({ir_helper, ir_server_ok});
    assert(v_ok.empty());
    std::cout << "[PASS] Inter-procedural cross-file taint (MCP tool -> helper -> open)\n";
}

void test_zero_false_positives_on_cli_examples_and_dunders() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    // 1. examples/ script must be ignored
    const std::string ex = "def write_cfg(filename):\n    return open(filename)\n";
    assert(solver.verify_file(parser.parse_source("examples/aliases.py", ex)).empty());

    // 2. __getattr__ proxy must be ignored
    const std::string dunder = "def __getattr__(self, name):\n    return getattr(open(self.f), name)\n";
    assert(solver.verify_file(parser.parse_source("src/click/utils.py", dunder)).empty());

    // 3. Local CLI config loader (not network boundary, no base/rel path join) must NOT false-alarm
    const std::string cli_cfg = "def _load_config(path):\n    with open(path) as f:\n        return f.read()\n";
    assert(solver.verify_file(parser.parse_source("cyclopts/config/_json.py", cli_cfg)).empty());

    std::cout << "[PASS] Zero false positives on examples/, __getattr__, and local CLI config loaders\n";
}

void test_tarjan_scc_cycle_detection() {
    sentinel::CallGraph g;
    g.add_edge("a", "b");
    g.add_edge("b", "c");
    g.add_edge("c", "a");
    g.add_edge("c", "d");
    auto m = g.analyze_sccs();
    assert(m.node_count == 4);
    assert(m.edge_count == 4);
    assert(m.cyclic_sccs.size() == 1);
    assert(m.cyclic_sccs[0].size() == 3);
    std::cout << "[PASS] Tarjan SCC cycle detection\n";
}

void test_sarif_and_mcp_protocol() {
    std::string init_resp = sentinel::handle_mcp_request(R"({"jsonrpc":"2.0","id":1,"method":"initialize"})");
    assert(init_resp.find("sentinel-cpp") != std::string::npos);

    std::string tools_resp = sentinel::handle_mcp_request(R"({"jsonrpc":"2.0","id":2,"method":"tools/list"})");
    assert(tools_resp.find("verify_path") != std::string::npos);

    std::string sarif = sentinel::render_sarif_report({});
    assert(sarif.find("\"version\": \"2.1.0\"") != std::string::npos);
    std::cout << "[PASS] SARIF 2.1.0 and JSON-RPC 2.0 MCP server protocol\n";
}

void test_precision_no_fp_on_real_world_patterns() {
    sentinel::PythonStructuralParser parser;
    sentinel::SymbolicInvariantSolver solver;

    // 1. DB connection param `conn` with constant f-string table name must NOT trigger INV-003
    const std::string sql_conn = R"(
TABLE = "docs"
def list_docs(conn):
    return conn.execute(f"SELECT id FROM {TABLE}").fetchall()
)";
    assert(solver.verify_file(parser.parse_source("app/store.py", sql_conn)).empty());

    // 2. UUID dict-key allowlist guard must NOT trigger INV-002
    const std::string dict_guard = R"(
from fastapi import FastAPI
from pathlib import Path

def cleanup(self, file_id: str):
    if file_id in self._metadata:
        file_path = Path(self._metadata[file_id]["file_path"])
        file_path.unlink(missing_ok=True)
)";
    assert(solver.verify_file(parser.parse_source("app/attachments.py", dict_guard)).empty());

    // 3. Validated opener wrapper must NOT trigger INV-002
    const std::string validated_open = R"(
from fastapi import FastAPI

def open_validated_file(file_path: str):
    validate_file_path(file_path)
    return open(file_path, "rb", opener=_open_validated)
)";
    assert(solver.verify_file(parser.parse_source("app/utils.py", validated_open)).empty());

    // 4. Private _-prefixed loopback helper must NOT emit standalone INV-007
    const std::string priv_ssrf = R"(
from fastapi import FastAPI
from urllib.request import urlopen

def _callback_looks_like_app(hostname: str):
    probe_url = f"http://{hostname}:8000/health"
    return urlopen(probe_url)
)";
    assert(solver.verify_file(parser.parse_source("app/oauth.py", priv_ssrf)).empty());

    std::cout << "[PASS] Zero false positives on DB conn, UUID dict allowlist, validated opener, and private helper\n";
}

}  // namespace

int main() {
    test_inv001_command_injection_buggy_vs_guarded();
    test_inv002_path_traversal_buggy_vs_guarded();
    test_inv003_dynamic_sql_buggy_vs_parameterized();
    test_inv004_unsafe_deserialization();
    test_inv005_missing_auth_guard();
    test_inv006_archive_zip_slip();
    test_inv007_ssrf_buggy_vs_guarded();
    test_interprocedural_cross_file_taint();
    test_zero_false_positives_on_cli_examples_and_dunders();
    test_tarjan_scc_cycle_detection();
    test_sarif_and_mcp_protocol();
    test_precision_no_fp_on_real_world_patterns();
    std::cout << "ALL 12 C++20 SENTINEL v0.2 TEST SUITES PASSED!\n";
    return 0;
}
