# Sentinel-CPP

A fast **C++20** inter-procedural symbolic security & invariant verifier inspired by formal verification's **tiny trusted core** principle: deterministic graph/taint/guard verification separated from untrusted AI search.

## What It Checks (v0.2)
| Rule | Invariant | Guard Recognized |
| :--- | :--- | :--- |
| **`INV-001`** | Tainted Command Execution (`subprocess.*(shell=True)`, `os.system`) | `shlex.quote` / allowlist |
| **`INV-002`** | Path Traversal Escape (intra- & **inter-procedural** cross-file taint) | `is_relative_to` / `.parents` / `commonpath` |
| **`INV-003`** | Dynamic SQL Injection (`.execute()` with f-string / formatting) | Parameterized query bindings |
| **`INV-004`** | Unsafe Deserialization / Code Exec (`yaml.load`, `pickle`, `eval`, `exec`) | `SafeLoader` / `safe_load` |
| **`INV-005`** | Missing Auth Guard on External Route/MCP State Mutation | `@require_auth` / dominating permission check |
| **`INV-006`** | Archive / Zip-Slip / Tar-Slip (`extractall`, `unpack_archive`) | `filter="data"` / containment guard |
| **`INV-007`** | SSRF on External Trust Boundaries (untrusted URL -> HTTP sink) | `validate_url` / host allowlist |

## Architecture
- **`IParser` (`src/parser.cpp`):** Structural Python IR parser with trust-boundary awareness (`FastAPI`, `Flask`, `MCP`, etc.) behind a clean interface ready for a `tree-sitter` C API adapter.
- **`CallGraph` (`src/cfg_graph.cpp`):** Directed call graph with **Tarjan's Strongly Connected Components ($O(V + E)$)** cycle detection and taint provenance chains.
- **`ISolver` (`src/solver.cpp`):** Two-pass inter-procedural function-summary & dominating-guard verifier emitting concrete line-by-line counterexample witness traces (with `-DSENTINEL_ENABLE_Z3=ON` compile hook for Z3 C++ SMT linking).
- **Outputs & Integrations:** Native CLI (`text`, `json`, **`SARIF 2.1.0`** for GitHub Code Scanning) + built-in **JSON-RPC 2.0 MCP stdio server** (`sentinel mcp`).

## Reproducible Micro-Benchmark (16 Cases: 8 Vulnerable vs. 8 Guarded)
Run locally via `python benchmarks/run_benchmark.py`:

| Tool | TP | FP | FN | TN | Precision | Recall | Total Time (16 cases) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **sentinel-cpp v0.2 (C++20)** | 8 | 0 | 0 | 8 | **100.0%** | **100.0%** | **277.0 ms** |
| bandit (Python) | 5 | 2 | 3 | 6 | 71.4% | 62.5% | 4842.3 ms |
| ruff `--select S` (Rust) | 5 | 2 | 3 | 6 | 71.4% | 62.5% | 565.5 ms |

*Note: This is our v0.2 synthetic + cross-file micro-benchmark; `benchmarks/run_real_world.py` tracks real-world open-source commit pairs as the corpus grows.*

### Real-World Speed & Precision Spot-Check
- **`pallets/click`** (31,025 lines, 1,163 functions, 18 cyclic SCCs): **154 ms**, 0 false positives.
- **`BrianPugh/cyclopts`** (97,585 lines, 4,418 functions, 51 cyclic SCCs): **267 ms**, 0 false positives.
- **`jlowin/fastmcp`** (15,975 functions, 71 cyclic SCCs): **2.24 s** (isolated 7 inter-procedural candidates).

## Build & Test
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

*(On Windows with MinGW64: add `-G "MinGW Makefiles"`.)*

## Usage
```bash
# Emit SARIF 2.1.0 for GitHub Code Scanning
./build/sentinel verify path/to/repo --format sarif --out sentinel.sarif

# JSON report with counterexample witness traces
./build/sentinel verify path/to/repo --format json

# Start JSON-RPC 2.0 MCP stdio server for AI coding agents
./build/sentinel mcp
```
