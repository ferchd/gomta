#!/usr/bin/env python3
"""Dedicated staging only: one authenticated synthetic message per interval.
Requires trusted TLS, an isolated test account and its local Maildir.
Set GOMTA_SOAK_PASSWORD in the environment. No production recipients.
Report is append-only for this run; a failure exits nonzero immediately.
"""
import argparse
from email.message import EmailMessage
import json
import os
from pathlib import Path
import smtplib
import ssl
import sys
import time
import uuid

def delivery_count(maildir, token):
    count = 0
    needle = ("Subject: gomta-soak-" + token).encode()
    for folder in ("new", "cur"):
        for path in (maildir / folder).iterdir():
            if path.is_file() and not path.is_symlink():
                with path.open("rb") as f:
                    header = f.read(65536).split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
                if needle in header.splitlines():
                    count += 1
    return count

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    p.add_argument("--port", type=int, default=587)
    p.add_argument("--account", required=True)
    p.add_argument("--maildir", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--hours", type=float, default=168)
    p.add_argument("--interval", type=int, default=300)
    p.add_argument("--delivery-timeout", type=int, default=60)
    p.add_argument("--staging-only", action="store_true", required=True)
    a = p.parse_args()
    if not 0 < a.hours <= 168 or not 60 <= a.interval <= 3600 or not 1 <= a.delivery_timeout < a.interval:
        raise ValueError("invalid duration, interval or delivery timeout")
    if "@" not in a.account or not all((a.maildir / x).is_dir() for x in ("new", "cur")):
        raise ValueError("provision an isolated local test mailbox first")
    password = os.environ["GOMTA_SOAK_PASSWORD"]
    tls = ssl.create_default_context()
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    start = time.monotonic()
    deadline = start + a.hours * 3600
    sent = []
    with a.report.open("x", encoding="utf-8") as report:
        def record(event, **fields):
            report.write(json.dumps({"event": event, "utc_epoch": time.time(), **fields}) + "\n")
            report.flush()
            os.fsync(report.fileno())
        record("start", planned_hours=a.hours, interval=a.interval)
        while time.monotonic() < deadline:
            began = time.monotonic()
            token = uuid.uuid4().hex
            msg = EmailMessage()
            msg["From"] = msg["To"] = a.account
            msg["Subject"] = "gomta-soak-" + token
            msg["Message-ID"] = "<" + token + "@" + a.account.split("@")[-1] + ">"
            msg.set_content("Synthetic GoMTA staging delivery probe.")
            try:
                with smtplib.SMTP(a.host, a.port, timeout=15) as smtp:
                    smtp.ehlo()
                    smtp.starttls(context=tls)
                    smtp.ehlo()
                    smtp.login(a.account, password)
                    if smtp.send_message(msg):
                        raise RuntimeError("recipient rejected")
                until = time.monotonic() + a.delivery_timeout
                while time.monotonic() < until and delivery_count(a.maildir, token) == 0:
                    time.sleep(1)
                if delivery_count(a.maildir, token) != 1:
                    raise RuntimeError("missing or duplicate delivery")
                sent.append(token)
                record("delivered", token=token, latency_seconds=round(time.monotonic()-began, 3))
            except Exception as exc:
                record("failure", token=token, error_type=type(exc).__name__)
                raise
            time.sleep(max(0, min(deadline, began + a.interval) - time.monotonic()))
        # Reconcile late duplicates and missing messages. The dedicated mailbox
        # must retain every probe throughout the run.
        for token in sent:
            if delivery_count(a.maildir, token) != 1:
                record("failure", token=token, reason="final reconciliation")
                raise RuntimeError("final reconciliation failed")
        if not sent:
            raise RuntimeError("no synthetic deliveries")
        elapsed = time.monotonic() - start
        record("complete", delivered=len(sent), elapsed_seconds=elapsed,
               qualifies_168h=elapsed >= 168*3600 and a.hours == 168)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, KeyError, smtplib.SMTPException) as exc:
        sys.exit(f"soak failed: {type(exc).__name__}")
