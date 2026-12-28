#pragma once

#include <istream>
#include <ostream>
#include <string>

namespace sentinel {

// Minimal, zero-dependency JSON-RPC 2.0 MCP stdio server exposing verify_path tool to AI agents.
std::string handle_mcp_request(const std::string& json_line);
int run_mcp_stdio_loop(std::istream& in, std::ostream& out);

}  // namespace sentinel
