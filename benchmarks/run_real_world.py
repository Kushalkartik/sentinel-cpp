"""Score sentinel.exe across all real-world bug/fix pairs fed from oss-engine."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess


def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    sentinel_exe = repo_root / "build" / "sentinel.exe"
    rw_root = repo_root / "benchmarks" / "real_world"
    if not rw_root.is_dir():
        print("No real-world benchmark cases recorded yet.")
        return

    cases = sorted(p for p in rw_root.iterdir() if p.is_dir() and (p / "metadata.json").is_file())
    if not cases:
        print("No real-world benchmark cases recorded yet.")
        return

    caught = gaps = fps = 0
    print("| Case ID | Repo | Bug Class | Buggy Flagged | Fixed Flagged | Status |")
    print("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for case_dir in cases:
        meta = json.loads((case_dir / "metadata.json").read_text(encoding="utf-8"))
        res_b = subprocess.run([str(sentinel_exe), "verify", str(case_dir / "buggy"), "--format", "json"], capture_output=True, text=True)
        res_f = subprocess.run([str(sentinel_exe), "verify", str(case_dir / "fixed"), "--format", "json"], capture_output=True, text=True)
        b_flag = int(json.loads(res_b.stdout).get("violation_count", 0)) > 0
        f_flag = int(json.loads(res_f.stdout).get("violation_count", 0)) > 0
        if b_flag and not f_flag:
            status = "CAUGHT"
            caught += 1
        elif f_flag:
            status = "FALSE_POSITIVE"
            fps += 1
        else:
            status = "GAP"
            gaps += 1
        print(f"| `{meta['case_id']}` | `{meta['repo_slug']}` | `{meta['bug_class']}` | {b_flag} | {f_flag} | **{status}** |")

    print(f"\nTotals: {len(cases)} case(s) — CAUGHT={caught}, GAP={gaps}, FALSE_POSITIVE={fps}")


if __name__ == "__main__":
    main()
