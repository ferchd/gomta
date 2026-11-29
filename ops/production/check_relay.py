#!/usr/bin/env python3
"""Run from an untrusted network against your own GoMTA MX only.
Requires a provisioned local recipient and an owned probe sender.
No DATA command is issued; the check never sends a message.
"""
import argparse
import json
import smtplib
import ssl
import sys

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    p.add_argument("--port", type=int, default=25)
    p.add_argument("--sender", required=True)
    p.add_argument("--local-recipient", required=True)
    p.add_argument("--authorized-target", action="store_true", required=True)
    a = p.parse_args()
    if "@" not in a.sender or "@" not in a.local_recipient:
        raise ValueError("supply valid envelope addresses")
    if a.local_recipient.lower().endswith("@example.invalid"):
        raise ValueError("local recipient must be provisioned")
    result = {}
    with smtplib.SMTP(a.host, a.port, timeout=15) as smtp:
        if smtp.ehlo()[0] != 250:
            raise RuntimeError("EHLO failed")
        if smtp.has_extn("starttls"):
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
        code, _ = smtp.mail(a.sender)
        if code != 250:
            raise RuntimeError(f"MAIL FROM rejected ({code}); test inconclusive")
        local, _ = smtp.rcpt(a.local_recipient)
        if local not in (250, 251):
            raise RuntimeError(f"local control recipient rejected ({local}); test inconclusive")
        smtp.rset()
        if smtp.mail(a.sender)[0] != 250:
            raise RuntimeError("second MAIL FROM rejected; test inconclusive")
        remote, reply = smtp.rcpt("probe@example.invalid")
        smtp.rset()
        result = {"local_rcpt": local, "external_rcpt": remote,
                  "response": reply.decode(errors="replace")}
    print(json.dumps(result, indent=2))
    if remote not in (550, 553, 554) or "relay" not in result["response"].lower():
        raise RuntimeError("external recipient not explicitly rejected for relay policy")

if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, smtplib.SMTPException) as exc:
        sys.exit(f"relay gate failed: {exc}")
