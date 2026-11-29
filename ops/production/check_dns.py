#!/usr/bin/env python3
"""Requires dig (dnsutils). Verify the public DNS of your mail domain.
Example: python3 ops/production/check_dns.py example.com mail.example.com \
 --ip 192.0.2.1 --selector default --dkim-public-key BASE64_PUBLIC_KEY
Checks DNS presence/identity, not actual SPF authorization or DMARC alignment.
"""
import argparse
import ipaddress
import json
import re
import shlex
import subprocess
import sys

def query(name, kind=None):
    args = ["dig", "+short", "+time=5", "+tries=2"]
    args += ["-x", name] if kind is None else [name, kind]
    out = subprocess.check_output(args, text=True, timeout=20)
    return [line.strip() for line in out.splitlines() if line.strip()]

def txt(name):
    return ["".join(shlex.split(line)) for line in query(name, "TXT")]

def canonical(name):
    return name.rstrip(".").lower()

def one(records, prefix):
    matched = [r for r in records if r.lower().startswith(prefix.lower())]
    if len(matched) != 1:
        raise RuntimeError(f"expected exactly one {prefix} record")
    return matched[0]

def tags(record):
    return dict(part.strip().split("=", 1) for part in record.split(";") if "=" in part)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("domain")
    p.add_argument("hostname")
    p.add_argument("--ip", action="append", required=True)
    p.add_argument("--selector", required=True)
    p.add_argument("--dkim-public-key", required=True)
    a = p.parse_args()
    expected = {ipaddress.ip_address(ip) for ip in a.ip}
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", x) for x in (a.domain, a.hostname, a.selector)):
        raise ValueError("invalid DNS name")
    mx = query(a.domain, "MX")
    if canonical(a.hostname) not in {canonical(r.split()[-1]) for r in mx}:
        raise RuntimeError("MX does not include expected host")
    actual = {ipaddress.ip_address(ip) for ip in query(a.hostname, "A") + query(a.hostname, "AAAA")
              if not ip.endswith(".")}
    if actual != expected:
        raise RuntimeError(f"A/AAAA mismatch: {actual}")
    for ip in expected:
        if canonical(a.hostname) not in {canonical(x) for x in query(str(ip))}:
            raise RuntimeError(f"PTR mismatch for {ip}")
    spf = one(txt(a.domain), "v=spf1 ")
    if "+all" in spf.split() or "all" in spf.split():
        raise RuntimeError("SPF permits all senders")
    dkim = tags(one(txt(a.selector + "._domainkey." + a.domain), "v=DKIM1"))
    if not dkim.get("p") or dkim["p"].strip() != a.dkim_public_key.strip():
        raise RuntimeError("DKIM public key mismatch")
    dmarc = tags(one(txt("_dmarc." + a.domain), "v=DMARC1"))
    if dmarc.get("p", "").strip() not in ("none", "quarantine", "reject"):
        raise RuntimeError("DMARC policy missing or invalid")
    print(json.dumps({"domain": a.domain, "mx": mx, "ips": sorted(map(str, actual)),
                      "spf": spf, "dkim_key_matches": True, "dmarc_policy": dmarc["p"]}, indent=2))

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f"DNS gate failed: {exc}")
