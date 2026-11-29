#!/usr/bin/env python3
"""Isolated Docker rollback drill. Does NOT touch existing deployments.
Usage: python3 ops/production/rollback_drill.py OLD_DIGEST NEW_DIGEST
Uses a unique temporary container and volume, --network none, synthetic mail
and generated test credentials. Both images must be trusted GoMTA images.
Successful runs delete only their temporary resources; failures retain evidence.
"""
import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import uuid

def docker(*args, env=None, timeout=90, capture=True):
    result = subprocess.run(["docker", *args], check=True, text=True,
                            capture_output=capture, timeout=timeout, env=env)
    return result.stdout.strip() if capture else ""

def wait_ready(name):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        try:
            docker("exec", name, "wget", "-q", "-O", "-", "http://127.0.0.1:8080/readyz")
            docker("exec", name, "gomta", "check", "-config", "/var/lib/gomta/gomta.yaml")
            return
        except subprocess.SubprocessError:
            time.sleep(2)
    raise RuntimeError("container did not become ready")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous")
    p.add_argument("candidate")
    a = p.parse_args()
    for ref in (a.previous, a.candidate):
        if not re.fullmatch(r"ferchd/gomta@sha256:[a-f0-9]{64}", ref):
            raise ValueError("both images must use immutable GoMTA digests")
    if a.previous == a.candidate:
        raise ValueError("candidate and previous digest must differ")
    for image in (a.previous, a.candidate):
        docker("pull", image, timeout=600, capture=False)
    suffix = uuid.uuid4().hex
    name = "gomta-drill-" + suffix
    volume = name + "-data"
    password = secrets.token_urlsafe(24)
    env = dict(os.environ, GOMTA_ADMIN_PASSWORD=password)
    docker("volume", "create", "--label", "gomta.production-drill="+suffix, volume)
    print(json.dumps({"drill": suffix, "volume": volume, "container": name}), flush=True)
    running = False
    tokens = []
    def start(image):
        nonlocal running
        docker("run", "-d", "--name", name, "--network", "none",
               "-v", volume+":/var/lib/gomta",
               "-e", "GOMTA_DOMAINS=example.test",
               "-e", "GOMTA_HOSTNAME=mail.example.test",
               "-e", "GOMTA_ADMIN_USER=postmaster@example.test",
               "-e", "GOMTA_ADMIN_PASSWORD",
               image, env=env)
        running = True
        wait_ready(name)
    def stop():
        nonlocal running
        docker("stop", "-t", "20", name)
        docker("rm", name)
        running = False
    def assert_messages():
        # Only synthetic mail is stored in this unique isolated volume.
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            output = docker("exec", name, "sh", "-c",
                            "find /var/lib/gomta/mail -type f -exec cat {} +")
            if all(output.count("Subject: "+token) == 1 for token in tokens):
                return
            time.sleep(1)
        raise RuntimeError("synthetic mail missing or duplicated after image transition")
    def probe():
        token = "rollback-" + uuid.uuid4().hex
        # -insecure is confined to this disposable network-none fixture using
        # gomta init's self-signed certificate; never use this on a real host.
        docker("exec", name, "gomta", "send", "-server", "127.0.0.1:5587",
               "-from", "postmaster@example.test", "-to", "postmaster@example.test",
               "-user", "postmaster@example.test", "-password", password,
               "-subject", token, "-insecure")
        tokens.append(token)
        assert_messages()
    try:
        start(a.previous)
        probe()
        stop()
        start(a.candidate)
        assert_messages()
        probe()
        stop()
        start(a.previous)
        assert_messages()
        probe()
        stop()
        docker("volume", "rm", volume)
        print(json.dumps({"rollback": "passed", "previous": a.previous,
                          "candidate": a.candidate, "synthetic_deliveries": len(tokens)}))
    except Exception:
        if running:
            try:
                docker("stop", "-t", "20", name)
            except subprocess.SubprocessError:
                pass
        print(f"Drill failed: retained isolated volume {volume}; inspect locally.", file=sys.stderr)
        raise

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        # Do not print command arguments: they may include fixture credentials.
        sys.exit(f"rollback drill failed: {type(exc).__name__}")
