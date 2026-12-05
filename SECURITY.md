# Security Policy

## Supported Versions

Security fixes target the latest release and the default `main` branch.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue with exploit details.

- Use GitHub Security Advisories ("Report a vulnerability" in the repository Security tab) when available, or contact the repository maintainer privately.
- Include affected file paths, reproduction preconditions, and an impact assessment.
- Please allow time for triage and a fix before public disclosure.

## Detailed Security Architecture and Audit History

For trust boundaries (control sockets, signed worker RPC, and Colab adapter guardrails) and the latest Cloudflare Security Audit record, see:

- [docs/SECURITY.md](docs/SECURITY.md)
- [AUDIT.md](AUDIT.md)
