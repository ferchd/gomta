#!/usr/bin/env python3
"""Offline backup/restore drill; Python 3.12+.
Stop the source GoMTA instance (or use a read-only filesystem snapshot).
Example:
 python3 ops/production/backup_restore_drill.py /srv/gomta /secure/backup.tar.gz \
 /srv/gomta-restore-drill --offline --image ferchd/gomta@sha256:VERIFIED_DIGEST
The archive contains private keys and mail: store it on encrypted storage.
Never restore over a live directory. Requires Linux and Docker; use secure storage.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tarfile

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def inventory(root):
    files = {}
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise RuntimeError(f"unsupported special file or symlink: {path.relative_to(root)}")
        if stat.S_ISREG(mode):
            files[path.relative_to(root).as_posix()] = (digest(path), stat.S_IMODE(mode))
    return files

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("archive", type=Path)
    p.add_argument("restore", type=Path)
    p.add_argument("--offline", action="store_true", required=True)
    p.add_argument("--image", required=True, help="verified immutable GoMTA image")
    a = p.parse_args()
    if not re.fullmatch(r"ferchd/gomta@sha256:[a-f0-9]{64}", a.image):
        raise ValueError("use a verified immutable image digest")
    src, archive, restore = (x.resolve() for x in (a.source, a.archive, a.restore))
    if not src.is_dir() or not (src / "gomta.yaml").is_file():
        raise ValueError("source must contain gomta.yaml")
    if archive == restore or archive.is_relative_to(src) or restore.is_relative_to(src) or src.is_relative_to(restore):
        raise ValueError("archive and restore must be separate from source")
    if archive.exists() or restore.exists():
        raise ValueError("archive and restore paths must not already exist")
    os.umask(0o077)
    before = inventory(src)
    # Exclusive creation and restrictive mode protect sensitive state.
    with archive.open("xb") as f:
        with tarfile.open(fileobj=f, mode="w:gz") as tar:
            tar.add(src, arcname="gomta", recursive=True)
    if before != inventory(src):
        raise RuntimeError("source changed during backup; discard archive")
    archive_hash = digest(archive)
    restore.mkdir(mode=0o700)
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        if any(not (m.isfile() or m.isdir()) or not
               (m.name == "gomta" or m.name.startswith("gomta/")) for m in members):
            raise RuntimeError("invalid backup members")
        tar.extractall(restore, filter="data")
    target = restore / "gomta"
    after = inventory(target)
    if before != after:
        raise RuntimeError("restore differs in content or file permissions")
    if archive_hash != digest(archive):
        raise RuntimeError("archive changed during drill")
    # The container can see only the restored state, never the original paths.
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only",
                    "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp",
                    "-v", f"{target}:/var/lib/gomta", a.image,
                    "check", "-config", "/var/lib/gomta/gomta.yaml"],
                   check=True, timeout=120)
    print(json.dumps({"archive_sha256": archive_hash, "verified_files": len(before),
                      "restored_path": str(target), "configuration_check": "passed"}, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, tarfile.TarError, subprocess.SubprocessError) as exc:
        sys.exit(f"restore drill failed: {exc}")
