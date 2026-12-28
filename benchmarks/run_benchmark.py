"""Reproducible 16-case benchmark: sentinel-cpp v0.2 vs bandit & ruff (including inter-procedural taint, Zip-Slip, SSRF)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import time


# Each case: (case_name, expected_vuln, {rel_filename: code})
CASES: list[tuple[str, bool, dict[str, str]]] = [
    ("inv001_cmd_vuln", True, {"a.py": "import subprocess\ndef run_job(user_arg: str):\n    cmd = 'ls ' + user_arg\n    subprocess.run(cmd, shell=True)\n"}),
    ("inv001_cmd_safe", False, {"a.py": "import shlex, subprocess\ndef run_job(user_arg: str):\n    safe = shlex.quote(user_arg)\n    subprocess.run(safe, shell=True)\n"}),
    ("inv002_path_vuln", True, {"a.py": "from pathlib import Path\ndef load_doc(base_dir: Path, rel_path: str):\n    target_path = (base_dir / rel_path).resolve()\n    return target_path.read_text()\n"}),
    ("inv002_path_safe", False, {"a.py": "from pathlib import Path\ndef load_doc(base_dir: Path, rel_path: str):\n    root = base_dir.resolve()\n    target_path = (root / rel_path).resolve()\n    if root not in target_path.parents:\n        raise ValueError('escape')\n    return target_path.read_text()\n"}),
    ("inv003_sql_vuln", True, {"a.py": "def get_user(cur, username: str):\n    cur.execute(f'SELECT * FROM users WHERE name={username}')\n"}),
    ("inv003_sql_safe", False, {"a.py": "def get_user(cur, username: str):\n    cur.execute('SELECT * FROM users WHERE name=?', (username,))\n"}),
    ("inv004_yaml_vuln", True, {"a.py": "import yaml\ndef parse_config(raw_yaml: str):\n    return yaml.load(raw_yaml)\n"}),
    ("inv004_yaml_safe", False, {"a.py": "import yaml\ndef parse_config(raw_yaml: str):\n    return yaml.load(raw_yaml, Loader=yaml.SafeLoader)\n"}),
    ("inv005_auth_vuln", True, {"a.py": "import os\nfrom fastapi import FastAPI\n@app.delete('/item')\ndef delete_item(item_id: str):\n    os.unlink(item_id)\n"}),
    ("inv005_auth_safe", False, {"a.py": "import os\nfrom fastapi import FastAPI\n@app.delete('/item')\n@require_auth\ndef delete_item(item_id: str):\n    os.unlink(item_id)\n"}),
    ("inv006_zipslip_vuln", True, {"a.py": "import tarfile\ndef unpack(archive_path: str, dest: str):\n    with tarfile.open(archive_path) as tf:\n        tf.extractall(dest)\n"}),
    ("inv006_zipslip_safe", False, {"a.py": "import tarfile\ndef unpack(archive_path: str, dest: str):\n    with tarfile.open(archive_path) as tf:\n        tf.extractall(dest, filter='data')\n"}),
    ("inv007_ssrf_vuln", True, {"a.py": "import requests\nfrom fastapi import FastAPI\n@app.get('/proxy')\ndef proxy(target_url: str):\n    return requests.get(target_url).text\n"}),
    ("inv007_ssrf_safe", False, {"a.py": "import requests\nfrom fastapi import FastAPI\n@app.get('/proxy')\ndef proxy(target_url: str):\n    if not validate_url(target_url):\n        raise ValueError('blocked')\n    return requests.get(target_url).text\n"}),
    (
        "interproc_mcp_vuln",
        True,
        {
            "storage.py": "def _read_internal(file_path: str):\n    with open(file_path) as fh:\n        return fh.read()\n",
            "server.py": "from mcp.server.fastmcp import FastMCP\nfrom storage import _read_internal\n@mcp.tool()\ndef read_doc(user_file: str):\n    return _read_internal(user_file)\n",
        },
    ),
    (
        "interproc_mcp_safe",
        False,
        {
            "storage.py": "def _read_internal(file_path: str):\n    with open(file_path) as fh:\n        return fh.read()\n",
            "server.py": "from pathlib import Path\nfrom mcp.server.fastmcp import FastMCP\nfrom storage import _read_internal\n@mcp.tool()\ndef read_doc(user_file: str):\n    p = Path(user_file).resolve()\n    if not p.is_relative_to(ROOT):\n        raise ValueError('blocked')\n    return _read_internal(p)\n",
        },
    ),
]


def score_tool(name: str, runner) -> dict:
    tp = fp = fn = tn = 0
    total_ms = 0.0
    for case_name, expected_vuln, files in CASES:
        with tempfile.TemporaryDirectory(prefix=f"bench_{case_name}_") as td:
            root = Path(td)
            for fname, code in files.items():
                (root / fname).write_text(code, encoding="utf-8")
            t0 = time.perf_counter()
            flagged = runner(root)
            total_ms += (time.perf_counter() - t0) * 1000.0
            if expected_vuln and flagged:
                tp += 1
            elif expected_vuln and not flagged:
                fn += 1
            elif not expected_vuln and flagged:
                fp += 1
            else:
                tn += 1

    precision = (tp / (tp + fp)) if (tp + fp) else 1.0
    recall = (tp / (tp + fn)) if (tp + fn) else 1.0
    return {
        "tool": name,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision * 100, 1),
        "recall": round(recall * 100, 1),
        "total_ms": round(total_ms, 1),
    }


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    sentinel_exe = repo_root / "build" / "sentinel.exe"
    oss_venv = repo_root.parent / "oss-engine" / ".venv" / "Scripts"
    bandit_exe = oss_venv / "bandit.exe"
    ruff_exe = oss_venv / "ruff.exe"

    def run_sentinel(d: Path) -> bool:
        proc = subprocess.run([str(sentinel_exe), "verify", str(d), "--format", "json"], capture_output=True, text=True)
        data = json.loads(proc.stdout)
        return int(data.get("violation_count", 0)) > 0

    def run_bandit(d: Path) -> bool:
        proc = subprocess.run([str(bandit_exe), "-r", str(d), "-q", "-f", "json"], capture_output=True, text=True)
        data = json.loads(proc.stdout)
        return len(data.get("results", [])) > 0

    def run_ruff_sec(d: Path) -> bool:
        proc = subprocess.run([str(ruff_exe), "check", "--select", "S", str(d), "--output-format", "json"], capture_output=True, text=True)
        data = json.loads(proc.stdout or "[]")
        return len(data) > 0

    results = [
        score_tool("sentinel-cpp v0.2 (C++20)", run_sentinel),
        score_tool("bandit (Python)", run_bandit),
        score_tool("ruff --select S (Rust)", run_ruff_sec),
    ]

    print("| Tool | TP | FP | FN | TN | Precision | Recall | Total Time (16 cases) |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in results:
        print(
            f"| {r['tool']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['tn']} | "
            f"{r['precision']}% | {r['recall']}% | {r['total_ms']} ms |"
        )


if __name__ == "__main__":
    main()
