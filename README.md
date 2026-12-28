# Sentinel-CPP

A fast **C++20** symbolic security & invariant verifier inspired by Lean's **tiny trusted core** principle: deterministic graph/taint/guard verification separated from untrusted AI search.

## Architecture
- **`IParser` (`src/parser.cpp`):** Structural Python IR parser (functions, decorators, assignments, security guards, sinks) with a clean interface ready for `tree-sitter` C API plug-in.
- **`CallGraph` & Taint Engine (`src/cfg_graph.cpp`):** Directed call graph with **Tarjan's SCC** cycle detection ($O(V + E)$) and intra-procedural taint provenance tracking.
- **`ISolver` (`src/solver.cpp`):** Flow-sensitive dominating-guard invariant checker (`INV-001` through `INV-005`) emitting exact counterexample witness traces, with `-DSENTINEL_ENABLE_Z3=ON` ready for Z3 C++ SMT linking.
- **Interfaces:** Native CLI (`text` / `json` / **`SARIF 2.1.0`**) + built-in **JSON-RPC 2.0 MCP stdio server** (`sentinel mcp`).

## Build & Test (Windows MinGW / Linux)
```powershell
cmake -G "MinGW Makefiles" -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## Usage
```powershell
.\build\sentinel.exe verify path\to\repo --format sarif --out sentinel.sarif
.\build\sentinel.exe verify path\to\repo --format json
.\build\sentinel.exe mcp
```
