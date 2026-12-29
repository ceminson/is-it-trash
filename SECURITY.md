# Security Policy

## 100% Local & Zero Telemetry
- `is-it-trash` runs completely offline using Python's standard library only.
- No repository source code, git logs, or secret scan results ever leave your machine.
- `install-hook` backs up any pre-existing `.git/hooks/pre-push` script before installing its gate.

## Reporting a Vulnerability
If you discover a secret-detection bypass, path traversal edge case, or CI check bug, please open a private GitHub Security Advisory without sharing real credentials.
