# Security Policy

agent-skill-scanner is a read-only static scanner: it never executes the
code it scans, never makes network requests, and never writes into the
scanned directory.

If you find a bypass (a malicious skill that scores low) or a false-positive
pattern, please open an issue with a minimal example skill. Do not include
real credentials in reports.
