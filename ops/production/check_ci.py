#!/usr/bin/env python3
"""Read-only release gate. Requires authenticated gh CLI and Python 3.9+.
Usage: python3 ops/production/check_ci.py [--sha SHA]
Exit 1 unless CI and Docker push workflows succeeded for the exact main SHA.
"""
import argparse
import json
import re
import subprocess
import sys

REPO = "ferchd/gomta"

def api(path):
    result = subprocess.run(["gh", "api", path], check=True, text=True,
                            capture_output=True, timeout=60)
    return json.loads(result.stdout)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha", help="Expected full SHA of current main")
    args = parser.parse_args()
    head = api(f"repos/{REPO}/branches/main")["commit"]["sha"]
    sha = args.sha or head
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or sha != head:
        raise RuntimeError("requested revision is not current main")
    checks = {}
    for workflow in ("ci.yml", "docker.yml"):
        data = api(f"repos/{REPO}/actions/workflows/{workflow}/runs"
                   f"?head_sha={sha}&branch=main&event=push&per_page=100")
        runs = [r for r in data["workflow_runs"] if r["head_sha"] == sha
                and r["head_branch"] == "main" and r["event"] == "push"]
        if not runs:
            raise RuntimeError(f"{workflow}: no push run for {sha}")
        run = max(runs, key=lambda r: (r["run_number"], r["run_attempt"]))
        checks[workflow] = {"status": run["status"],
                            "conclusion": run["conclusion"], "url": run["html_url"]}
    print(json.dumps({"sha": sha, "checks": checks}, indent=2))
    if api(f"repos/{REPO}/branches/main")["commit"]["sha"] != sha:
        raise RuntimeError("main advanced during verification; repeat")
    return 0 if all(c["status"] == "completed" and c["conclusion"] == "success"
                    for c in checks.values()) else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"CI gate failed: {exc}")
