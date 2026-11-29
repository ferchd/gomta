#!/usr/bin/env python3
"""Check an owned SMTP endpoint using trusted TLS; no mail or credentials sent.
Example: python3 ops/production/check_tls.py mail.example.com --port 587
Use --implicit for port 465; run from the intended client network.
"""
import argparse
import json
import smtplib
import ssl
import sys
import time

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    p.add_argument("--port", type=int, default=587)
    p.add_argument("--implicit", action="store_true")
    p.add_argument("--min-days", type=int, default=14)
    a = p.parse_args()
    if a.min_days < 1:
        raise ValueError("min-days must be positive")
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if a.implicit:
        smtp = smtplib.SMTP_SSL(a.host, a.port, timeout=15, context=ctx)
    else:
        smtp = smtplib.SMTP(a.host, a.port, timeout=15)
    with smtp:
        if smtp.ehlo()[0] != 250:
            raise RuntimeError("EHLO failed")
        if not a.implicit:
            if smtp.has_extn("auth"):
                raise RuntimeError("AUTH advertised before TLS")
            if not smtp.has_extn("starttls"):
                raise RuntimeError("STARTTLS absent")
            smtp.starttls(context=ctx)
            if smtp.ehlo()[0] != 250:
                raise RuntimeError("post-TLS EHLO failed")
        cert = smtp.sock.getpeercert()
        days = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
        print(json.dumps({"host": a.host, "port": a.port, "tls": smtp.sock.version(),
                          "expires": cert["notAfter"], "days_remaining": round(days, 2)}, indent=2))
        if days < a.min_days:
            raise RuntimeError("certificate expires too soon")
        if a.port in (465, 587) and not smtp.has_extn("auth"):
            raise RuntimeError("submission does not advertise AUTH after TLS")

if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, smtplib.SMTPException) as exc:
        sys.exit(f"TLS gate failed: {exc}")
