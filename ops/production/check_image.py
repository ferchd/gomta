#!/usr/bin/env python3
"""Verify a published GoMTA image, both supported platforms and revision labels.
Requires Docker with buildx. Example:
 python3 ops/production/check_image.py ferchd/gomta:sha-abcdef0 FULL_GIT_SHA
Deploy using only the emitted repository@sha256 reference.
"""
import argparse
import json
import re
import subprocess
import sys

def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=300)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image")
    p.add_argument("revision")
    a = p.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", a.revision):
        raise ValueError("revision must be a full SHA")
    if not re.fullmatch(r"ferchd/gomta(?::[A-Za-z0-9_.-]+|@sha256:[a-f0-9]{64})", a.image):
        raise ValueError("expected explicit GoMTA image tag or digest")
    if a.image.endswith((":latest", ":main")):
        raise ValueError("mutable deployment tag is not permitted")
    info = docker("buildx", "imagetools", "inspect", a.image)
    match = re.search(r"(?m)^Digest:\s+(sha256:[a-f0-9]{64})\s*$", info)
    if not match:
        raise RuntimeError("registry did not report an index digest")
    ref = "ferchd/gomta@" + match.group(1)
    if "@" in a.image and ref != a.image:
        raise RuntimeError("digest mismatch")
    index = json.loads(docker("buildx", "imagetools", "inspect", "--raw", ref))
    for arch in ("amd64", "arm64"):
        matches = [x for x in index.get("manifests", [])
                   if x.get("platform", {}).get("os") == "linux"
                   and x.get("platform", {}).get("architecture") == arch]
        if len(matches) != 1:
            raise RuntimeError(f"expected one linux/{arch} manifest")
        platform_ref = "ferchd/gomta@" + matches[0]["digest"]
        image = json.loads(docker("buildx", "imagetools", "inspect", "--format",
                                  "{{json .Image}}", platform_ref))
        labels = image.get("config", {}).get("Labels", {})
        if labels.get("org.opencontainers.image.revision") != a.revision:
            raise RuntimeError(f"revision label mismatch for linux/{arch}")
    print(json.dumps({"image": ref, "revision": a.revision,
                      "platforms": ["linux/amd64", "linux/arm64"]}, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"image verification failed: {exc}")
