#!/usr/bin/env python3
"""One-shot monitor for a private GoMTA status endpoint.
Run every minute via systemd timer or equivalent. Optional node_exporter
textfile output is atomically replaced. Keep status and metrics private.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import smtplib
import sys
import tempfile
import time
from urllib.request import urlopen

def get(url):
    with urlopen(url, timeout=10) as response:
        return response.read(1024 * 1024)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--status", default="http://127.0.0.1:8080")
    p.add_argument("--smtp-host", default="127.0.0.1")
    p.add_argument("--smtp-port", type=int, default=2525)
    p.add_argument("--spool", required=True)
    p.add_argument("--textfile", type=Path)
    p.add_argument("--max-queued", type=int, default=100)
    p.add_argument("--max-failed", type=int, default=0)
    p.add_argument("--min-free-percent", type=float, default=20)
    a = p.parse_args()
    if min(a.max_queued, a.max_failed) < 0 or not 0 <= a.min_free_percent <= 100:
        raise ValueError("invalid monitoring threshold")
    metrics = {"gomta_probe_timestamp_seconds": int(time.time()),
               "gomta_ready": 0, "gomta_smtp_up": 0, "gomta_stats_up": 0,
               "gomta_disk_probe_up": 0}
    errors = []
    try:
        get(a.status.rstrip("/") + "/readyz")
        metrics["gomta_ready"] = 1
    except Exception:
        errors.append("readiness check failed")
    try:
        with smtplib.SMTP(a.smtp_host, a.smtp_port, timeout=10) as smtp:
            if smtp.ehlo()[0] != 250:
                raise RuntimeError("EHLO rejected")
            metrics["gomta_smtp_up"] = 1
    except Exception:
        errors.append("SMTP handshake failed")
    try:
        stats = json.loads(get(a.status.rstrip("/") + "/stats"))
        queue = stats["queue"]
        for name in ("queued", "failed", "quarantined", "corrupt"):
            value = queue[name]
            if type(value) is not int or value < 0:
                raise ValueError("invalid queue count")
            metrics["gomta_queue_" + name] = value
        metrics["gomta_stats_up"] = 1
        if queue["queued"] > a.max_queued or queue["failed"] > a.max_failed or queue["corrupt"] > 0:
            errors.append("queue threshold breached")
    except Exception:
        errors.append("stats unavailable or invalid")
    try:
        disk = shutil.disk_usage(a.spool)
        free = 100 * disk.free / disk.total
        metrics["gomta_disk_free_percent"] = free
        metrics["gomta_disk_probe_up"] = 1
        if free < a.min_free_percent:
            errors.append("spool disk free space below threshold")
    except Exception:
        errors.append("spool disk probe failed")
    metrics["gomta_probe_ok"] = int(not errors)
    if a.textfile:
        with tempfile.NamedTemporaryFile(mode="w", dir=a.textfile.parent,
                                         prefix=".gomta-", delete=False) as f:
            tmp = Path(f.name)
            for key, value in metrics.items():
                f.write(f"{key} {value}\n")
        try:
            os.chmod(tmp, 0o644)
            os.replace(tmp, a.textfile)
        finally:
            tmp.unlink(missing_ok=True)
    print(json.dumps({"metrics": metrics, "errors": errors}, indent=2))
    return int(bool(errors))

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        sys.exit(f"monitor failed: {exc}")
