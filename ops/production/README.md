# Production acceptance gates

This is a release runbook for the twelve independent production PRs. Merge and
review all twelve before executing the complete suite. The tools do not deploy
to production. Passing GitHub CI alone is not production authorization.

## Evidence and order

Use a dedicated staging deployment with synthetic mail, its own domain/account,
trusted certificates and a separate persistent volume. Record the final main
SHA and immutable image index digest with every result. Save evidence in a
restricted location, not in the public repository. Never save credentials or
real mail in logs.

| Gate | Tool or evidence | Acceptance |
| --- | --- | --- |
| 1 | `python3 ops/production/check_ci.py --sha FULL_SHA` | CI and Docker push runs completed successfully for current main |
| 2 | `python3 ops/production/check_image.py IMAGE_TAG FULL_SHA` | Both architecture manifests and source labels verified; record emitted digest |
| 3 | `bash ops/production/check_vulnerabilities.sh IMAGE_DIGEST` | Current govulncheck and Trivy databases; no reachable Go or HIGH/CRITICAL image findings |
| 4 | `python3 ops/production/check_relay.py --help` | From outside trusted networks, local RCPT succeeds and non-local RCPT explicitly denied; no DATA |
| 5 | `go test -race ./queue -run TestProductionCrashRecovery -count=10` | Accepted queued data survives an abrupt process kill and is delivered after restart |
| 6 | `go test -race ./queue ./internal/smtpserver -run TestProduction -count=10` | Resource limits and simulated write failure tests pass; staging ENOSPC and workload tests additionally required |
| 7 | `python3 ops/production/check_tls.py --help` | Valid chain, hostname, expiry and TLS for every exposed listener |
| 8 | `python3 ops/production/check_dns.py --help` | Required DNS records and public DKIM key verified; actual recipient headers pass SPF/DKIM/DMARC alignment |
| 9 | `python3 ops/production/backup_restore_drill.py --help` | Offline archive restored to isolated directory; exact file integrity and config validation |
| 10 | `python3 ops/production/monitor.py --help` | Probes scheduled every minute, metrics collected, alert rules loaded and test notifications received |
| 11 | `python3 ops/production/soak.py --help` | 168 hours elapsed with no failed/missing/duplicate synthetic delivery and no unacceptable resource growth |
| 12 | `python3 ops/production/rollback_drill.py --help` | Previous to candidate to previous digest transition passes with persisted synthetic mail |

## Operational prerequisites

- Python 3.12+, Bash, Docker and buildx, authenticated GitHub CLI, dig,
  govulncheck and Trivy. Install maintained scanner versions from trusted
  sources and keep their databases current. Do not suppress vulnerabilities.
- Use verified TLS for live traffic; never disable certificate verification.
- Run the external relay check only against a server you own and from a
  non-trusted source network. Confirm the external recipient is non-local.
- Stage public MX only with port 25 available, a matching PTR, correct SPF/DKIM/
  DMARC and provisioned local recipients. Do not use real customer data.
- Schedule monitor.py with a service timer; configure node_exporter textfile
  collector and load prometheus-alerts.yml into Prometheus. Test alert routing
  through the operator's alert manager. Defaults are for a single low-volume
  host; calibrate thresholds for your workload.
- For backup, stop writers or use a consistent snapshot. Back up all configured
  external state separately; keep private keys and mail encrypted at rest.
  Restore on a separate volume with the same file ownership.
- Before rollback, snapshot production storage and validate actual deployment
  configuration against both images in staging. The isolated fixture drill
  cannot prove compatibility of every real-world configuration or external
  backend. Never downgrade live data without a verified recovery plan.

## Remaining manual validation

The deterministic spool write failure is not an actual ENOSPC test. In a
disposable staging filesystem with a hard capacity limit, verify that a full
spool does not acknowledge an unpersisted message and that accepted messages
are delivered after capacity is restored. Never fill a host or live data disk.
Measure throughput, queue age, process RSS, disk growth and delivery latency
under the expected workload. Define thresholds before the run.

The local Maildir soak is not a test of all remote MX providers, DNS failures,
filters or external relays. Perform separate interoperability and delivery
tests with controlled mailboxes. Test certificate renewal and restart before
the first production certificate expires.

A short soak is a smoke test, never a substitute for the full 168-hour run.
The checklist is complete only when every gate has evidence for the same
candidate revision and environment, and an operator approves the release.
