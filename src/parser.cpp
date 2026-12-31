#include "sentinel/parser.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace sentinel {
namespace {

std::string trim(std::string_view sv) {
    std::size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) ++start;
    std::size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) --end;
    return std::string(sv.substr(start, end - start));
}

int leading_indent(std::string_view line) {
    int count = 0;
    for (char c : line) {
        if (c == ' ') ++count;
        else if (c == '\t') count += 4;
        else break;
    }
    return count;
}

std::string strip_comment(std::string_view line) {
    bool in_single = false;
    bool in_double = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '\'' && !in_double) in_single = !in_single;
        else if (c == '"' && !in_single) in_double = !in_double;
        else if (c == '#' && !in_single && !in_double) return std::string(line.substr(0, i));
    }
    return std::string(line);
}

bool is_ident_start(char c) {
    return std::isalpha(static_cast<unsigned char>(c)) || c == '_';
}

bool is_ident_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

const std::unordered_set<std::string>& python_keywords() {
    static const std::unordered_set<std::string> kw = {
        "False", "None", "True", "and", "as", "assert", "async", "await", "break",
        "class", "continue", "def", "del", "elif", "else", "except", "finally",
        "for", "from", "global", "if", "import", "in", "is", "lambda", "nonlocal",
        "not", "or", "pass", "raise", "return", "try", "while", "with", "yield",
        "self", "cls", "str", "int", "float", "bool", "dict", "list", "set", "Path"
    };
    return kw;
}

std::vector<std::string> extract_identifiers(std::string_view expr) {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    bool in_single = false;
    bool in_double = false;
    bool is_fstring = false;
    int brace_depth = 0;

    for (std::size_t i = 0; i < expr.size();) {
        char c = expr[i];
        if (!in_single && !in_double && (c == 'f' || c == 'F') && i + 1 < expr.size() &&
            (expr[i + 1] == '\'' || expr[i + 1] == '"')) {
            is_fstring = true;
            if (expr[i + 1] == '\'') in_single = true;
            else in_double = true;
            i += 2;
            continue;
        }
        if (c == '\'' && !in_double) {
            in_single = !in_single;
            if (!in_single) { is_fstring = false; brace_depth = 0; }
            ++i;
            continue;
        }
        if (c == '"' && !in_single) {
            in_double = !in_double;
            if (!in_double) { is_fstring = false; brace_depth = 0; }
            ++i;
            continue;
        }
        if ((in_single || in_double) && is_fstring) {
            if (c == '{') { ++brace_depth; ++i; continue; }
            if (c == '}' && brace_depth > 0) { --brace_depth; ++i; continue; }
        }
        if ((in_single || in_double) && !(is_fstring && brace_depth > 0)) {
            ++i;
            continue;
        }

        if (is_ident_start(c)) {
            std::size_t j = i + 1;
            while (j < expr.size() && is_ident_char(expr[j])) ++j;
            std::string tok(expr.substr(i, j - i));
            bool after_dot = (i > 0 && expr[i - 1] == '.');
            if (!after_dot && !python_keywords().count(tok) && !seen.count(tok)) {
                seen.insert(tok);
                out.push_back(tok);
            }
            i = j;
        } else {
            ++i;
        }
    }
    return out;
}

// Extract direct function calls `foo(arg1, arg2)` or `self.foo(arg1, arg2)` for inter-procedural taint
std::vector<std::pair<std::string, std::vector<std::string>>> extract_user_calls(std::string_view expr) {
    std::vector<std::pair<std::string, std::vector<std::string>>> calls;
    bool in_single = false;
    bool in_double = false;
    for (std::size_t i = 0; i < expr.size(); ++i) {
        char c = expr[i];
        if (c == '\'' && !in_double) { in_single = !in_single; continue; }
        if (c == '"' && !in_single) { in_double = !in_double; continue; }
        if (in_single || in_double) continue;

        if (is_ident_start(c)) {
            std::size_t j = i + 1;
            while (j < expr.size() && is_ident_char(expr[j])) ++j;
            std::string name(expr.substr(i, j - i));
            if (j < expr.size() && expr[j] == '(' && !python_keywords().count(name)) {
                // Find matching ')'
                int depth = 0;
                std::size_t k = j;
                for (; k < expr.size(); ++k) {
                    if (expr[k] == '(') ++depth;
                    else if (expr[k] == ')') {
                        --depth;
                        if (depth == 0) break;
                    }
                }
                if (k < expr.size() && k > j) {
                    std::string_view arg_str = expr.substr(j + 1, k - j - 1);
                    // Split top-level comma-separated args and extract first identifier in each arg
                    std::vector<std::string> arg_vars;
                    std::size_t start = 0;
                    int adepth = 0;
                    for (std::size_t a = 0; a <= arg_str.size(); ++a) {
                        if (a < arg_str.size()) {
                            char ac = arg_str[a];
                            if (ac == '(' || ac == '[' || ac == '{') ++adepth;
                            else if (ac == ')' || ac == ']' || ac == '}') --adepth;
                        }
                        if (a == arg_str.size() || (arg_str[a] == ',' && adepth == 0)) {
                            std::string_view piece = arg_str.substr(start, a - start);
                            start = a + 1;
                            auto ids = extract_identifiers(piece);
                            arg_vars.push_back(ids.empty() ? "" : ids.front());
                        }
                    }
                    calls.emplace_back(std::move(name), std::move(arg_vars));
                }
            }
            i = j - 1;
        }
    }
    return calls;
}

std::vector<std::string> parse_param_list(std::string_view sig) {
    std::vector<std::string> params;
    auto open = sig.find('(');
    auto close = sig.rfind(')');
    if (open == std::string_view::npos || close == std::string_view::npos || close <= open) return params;
    std::string_view inside = sig.substr(open + 1, close - open - 1);
    std::size_t start = 0;
    int depth = 0;
    for (std::size_t i = 0; i <= inside.size(); ++i) {
        if (i < inside.size()) {
            char c = inside[i];
            if (c == '[' || c == '(' || c == '{') ++depth;
            if (c == ']' || c == ')' || c == '}') --depth;
        }
        if (i == inside.size() || (inside[i] == ',' && depth == 0)) {
            std::string piece = trim(inside.substr(start, i - start));
            start = i + 1;
            if (piece.empty() || piece == "*" || piece == "/") continue;
            while (!piece.empty() && piece.front() == '*') piece.erase(piece.begin());
            auto colon = piece.find(':');
            if (colon != std::string::npos) piece = trim(piece.substr(0, colon));
            auto eq = piece.find('=');
            if (eq != std::string::npos) piece = trim(piece.substr(0, eq));
            if (!piece.empty() && piece != "self" && piece != "cls") params.push_back(piece);
        }
    }
    return params;
}

std::string to_lower(std::string_view sv) {
    std::string out(sv);
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

bool contains_any(const std::string& hay, const std::vector<std::string>& needles) {
    for (const auto& n : needles) {
        if (hay.find(n) != std::string::npos) return true;
    }
    return false;
}

bool is_test_filepath(std::string_view fp) {
    std::string norm(fp);
    std::replace(norm.begin(), norm.end(), '\\', '/');
    return norm.rfind("tests/", 0) == 0 || norm.find("/tests/") != std::string::npos ||
           norm.find("/test_") != std::string::npos || norm.rfind("test_", 0) == 0 ||
           norm.find("_test.py") != std::string::npos;
}

bool is_non_prod_filepath(std::string_view fp) {
    std::string norm = to_lower(fp);
    std::replace(norm.begin(), norm.end(), '\\', '/');
    for (const char* prefix : {"examples/", "example/", "docs/", "doc/", "scripts/", "benchmarks/", "demo/", "demos/", "samples/"}) {
        if (norm.rfind(prefix, 0) == 0 || norm.find(std::string("/") + prefix) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool is_dunder_proxy_name(const std::string& fn_name) {
    return fn_name == "__getattr__" || fn_name == "__getattribute__" ||
           fn_name == "__setattr__" || fn_name == "__repr__" || fn_name == "__str__";
}

std::string detect_callee(const std::string& line) {
    static const std::vector<std::string> tracked_callees = {
        "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output",
        "os.system", "os.popen", "os.unlink", "os.remove", "shutil.rmtree",
        "shutil.unpack_archive", ".extractall(",
        "pickle.loads", "pickle.load", "yaml.load", "yaml.unsafe_load",
        "requests.get", "requests.post", "requests.request",
        "httpx.get", "httpx.post", "httpx.request", "urllib.request.urlopen", "urlopen(",
        "eval(", "exec(", ".execute(", ".read_text(", ".write_text(", ".unlink(",
        "open(", "Path("
    };
    for (const auto& c : tracked_callees) {
        if (line.find(c) != std::string::npos) {
            if (c.back() == '(') return c.substr(0, c.size() - 1);
            return c;
        }
    }
    return "";
}

StatementIR parse_statement(std::size_t line_no, int indent, const std::string& cleaned) {
    StatementIR stmt;
    stmt.line = line_no;
    stmt.indent = indent;
    stmt.raw_text = cleaned;
    stmt.referenced_vars = extract_identifiers(cleaned);
    stmt.user_calls = extract_user_calls(cleaned);

    std::string low = to_lower(cleaned);

    // 1. Dominating security guards
    bool is_path_guard_call = contains_any(low, {".relative_to(", "validate_file_path(", "validate_path(", "check_path(", "opener="});
    bool is_dict_allowlist_guard =
        (low.rfind("if ", 0) == 0 && (low.find(" in ") != std::string::npos || low.find(" not in ") != std::string::npos) &&
         contains_any(low, {"self._", "metadata", "registry", "allowlist", "allowed", "store"}));
    if (is_path_guard_call || is_dict_allowlist_guard ||
        (contains_any(low, {"is_relative_to", "commonpath", ".parents", "realpath", "normpath"}) &&
         (low.rfind("if ", 0) == 0 || low.rfind("assert ", 0) == 0 || low.find("not in") != std::string::npos ||
          low.find("startswith") != std::string::npos))) {
        stmt.kind = StmtKind::Guard;
        stmt.guard_kind = GuardKind::PathContainment;
        stmt.guarded_vars = stmt.referenced_vars;
        return stmt;
    }
    if (contains_any(low, {"shlex.quote", "shlex.split", "allowed_commands", "allowlist"})) {
        stmt.kind = StmtKind::Guard;
        stmt.guard_kind = GuardKind::ShellAllowlist;
        stmt.guarded_vars = stmt.referenced_vars;
        return stmt;
    }
    if (contains_any(low, {"allowed_hosts", "allowed_domains", "is_private", "is_loopback",
                           "validate_url", "check_url", "urlparse"}) &&
        (low.rfind("if ", 0) == 0 || low.rfind("assert ", 0) == 0 || low.find("validate_url") != std::string::npos ||
         low.find("check_url") != std::string::npos)) {
        stmt.kind = StmtKind::Guard;
        stmt.guard_kind = GuardKind::UrlAllowlist;
        stmt.guarded_vars = stmt.referenced_vars;
        return stmt;
    }
    if (contains_any(low, {"require_auth", "check_auth", "is_authenticated", "has_permission",
                           "check_permission", "is_admin", "current_user", "verify_token", "authorize("}) &&
        (low.rfind("if ", 0) == 0 || low.rfind("assert ", 0) == 0 || low.find("check_") != std::string::npos ||
         low.find("require_") != std::string::npos || low.find("verify_") != std::string::npos ||
         low.find("authorize(") != std::string::npos)) {
        stmt.kind = StmtKind::Guard;
        stmt.guard_kind = GuardKind::AuthPermission;
        stmt.guarded_vars = stmt.referenced_vars;
        return stmt;
    }

    // 2. Tracked sinks
    stmt.callee = detect_callee(cleaned);
    stmt.has_shell_true = (cleaned.find("shell=True") != std::string::npos ||
                           cleaned.find("shell = True") != std::string::npos);
    stmt.has_safe_loader = (cleaned.find("SafeLoader") != std::string::npos ||
                            cleaned.find("CSafeLoader") != std::string::npos ||
                            cleaned.find("safe_load") != std::string::npos);
    stmt.has_archive_safe_filter =
        (low.find("filter=\"data\"") != std::string::npos || low.find("filter='data'") != std::string::npos ||
         low.find("filter=\"tar\"") != std::string::npos || low.find("filter='tar'") != std::string::npos);

    if (stmt.callee == ".execute") {
        stmt.has_dynamic_sql =
            (cleaned.find("f\"") != std::string::npos || cleaned.find("f'") != std::string::npos ||
             cleaned.find(".format(") != std::string::npos || cleaned.find(" + ") != std::string::npos ||
             cleaned.find(" % ") != std::string::npos);
    }
    stmt.is_state_mutation = contains_any(
        low, {"os.unlink", "os.remove", "shutil.rmtree", ".unlink(", ".delete(", "drop table", "delete from"});

    // 3. Assignment `var = rhs`
    std::size_t eq_pos = std::string::npos;
    for (std::size_t i = 0; i < cleaned.size(); ++i) {
        if (cleaned[i] == '=') {
            char prev = (i > 0) ? cleaned[i - 1] : '\0';
            char next = (i + 1 < cleaned.size()) ? cleaned[i + 1] : '\0';
            if (prev != '=' && prev != '!' && prev != '<' && prev != '>' && next != '=') {
                eq_pos = i;
                break;
            }
        }
    }
    if (eq_pos != std::string::npos && low.rfind("if ", 0) != 0 && low.rfind("elif ", 0) != 0 &&
        low.rfind("return ", 0) != 0) {
        std::string lhs = trim(cleaned.substr(0, eq_pos));
        auto colon = lhs.find(':');
        if (colon != std::string::npos) lhs = trim(lhs.substr(0, colon));
        if (!lhs.empty() && is_ident_start(lhs[0]) &&
            std::all_of(lhs.begin(), lhs.end(), is_ident_char)) {
            stmt.kind = StmtKind::Assign;
            stmt.assign_target = lhs;
            stmt.referenced_vars = extract_identifiers(cleaned.substr(eq_pos + 1));
            stmt.user_calls = extract_user_calls(cleaned.substr(eq_pos + 1));
            return stmt;
        }
    }

    if (!stmt.callee.empty() || stmt.is_state_mutation || !stmt.user_calls.empty()) {
        stmt.kind = StmtKind::Call;
    } else if (low.rfind("return ", 0) == 0 || low == "return") {
        stmt.kind = StmtKind::Return;
    }
    return stmt;
}

}  // namespace

FileIR PythonStructuralParser::parse_source(std::string_view file_path, std::string_view source) const {
    FileIR file_ir;
    file_ir.file_path = std::string(file_path);
    file_ir.is_test_file = is_test_filepath(file_path);
    file_ir.is_non_prod_file = is_non_prod_filepath(file_path);

    std::istringstream iss{std::string(source)};
    std::string raw_line;
    std::size_t line_no = 0;

    std::vector<std::string> pending_decorators;
    bool in_function = false;
    int func_indent = -1;
    FunctionIR current_fn;

    auto flush_function = [&]() {
        if (in_function) {
            current_fn.end_line = line_no;
            file_ir.functions.push_back(std::move(current_fn));
            current_fn = FunctionIR{};
            in_function = false;
            func_indent = -1;
        }
    };

    while (std::getline(iss, raw_line)) {
        ++line_no;
        std::string no_comment = strip_comment(raw_line);
        std::string cleaned = trim(no_comment);
        if (cleaned.empty()) continue;

        int indent = leading_indent(no_comment);

        if (in_function && indent <= func_indent && cleaned[0] != '@') {
            flush_function();
        }

        if (cleaned[0] == '@') {
            if (in_function && indent <= func_indent) flush_function();
            pending_decorators.push_back(cleaned);
            continue;
        }

        if (cleaned.rfind("import ", 0) == 0 || cleaned.rfind("from ", 0) == 0) {
            file_ir.imports.push_back(cleaned);
            std::string li = to_lower(cleaned);
            if (contains_any(li, {"fastapi", "flask", "starlette", "aiohttp", "mcp", "fastmcp", "django", "tornado", "quart"})) {
                file_ir.has_network_framework = true;
            }
            pending_decorators.clear();
            continue;
        }

        bool is_def = (cleaned.rfind("def ", 0) == 0 || cleaned.rfind("async def ", 0) == 0);
        if (is_def) {
            flush_function();
            std::size_t name_start = (cleaned.rfind("async def ", 0) == 0) ? 10 : 4;
            std::size_t paren = cleaned.find('(', name_start);
            std::string fn_name = (paren != std::string::npos)
                                      ? trim(cleaned.substr(name_start, paren - name_start))
                                      : trim(cleaned.substr(name_start));

            current_fn = FunctionIR{};
            current_fn.name = fn_name;
            current_fn.file_path = file_ir.file_path;
            current_fn.start_line = line_no;
            current_fn.params = parse_param_list(cleaned);
            current_fn.decorators = pending_decorators;
            current_fn.is_test_function = file_ir.is_test_file || (fn_name.rfind("test_", 0) == 0);
            current_fn.is_dunder_proxy = is_dunder_proxy_name(fn_name);

            bool has_route_dec = false;
            for (const auto& d : pending_decorators) {
                std::string ld = to_lower(d);
                if (contains_any(ld, {".route(", ".get(", ".post(", ".delete(", ".put(", ".patch(",
                                      ".tool(", ".resource(", "mcp.tool", "router."})) {
                    has_route_dec = true;
                }
            }
            std::string low_name = to_lower(fn_name);
            current_fn.is_route_or_handler =
                has_route_dec ||
                (file_ir.has_network_framework && contains_any(low_name, {"handle_", "endpoint", "api_", "webhook"}));

            pending_decorators.clear();
            in_function = true;
            func_indent = indent;
            continue;
        }

        pending_decorators.clear();
        if (in_function) {
            current_fn.statements.push_back(parse_statement(line_no, indent, cleaned));
        }
    }

    flush_function();
    file_ir.total_lines = line_no;
    return file_ir;
}

FileIR PythonStructuralParser::parse_file(const std::filesystem::path& path, std::string_view display_path) const {
    std::string effective_path =
        display_path.empty() ? path.filename().generic_string() : std::string(display_path);
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        FileIR empty;
        empty.file_path = effective_path;
        return empty;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return parse_source(effective_path, oss.str());
}

}  // namespace sentinel
