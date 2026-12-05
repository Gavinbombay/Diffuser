# Contributing to Diffuser

Thank you for your interest in contributing to Diffuser.

## Development Setup

1. Check Rust formatting and run unit tests:
   ```sh
   cargo fmt --all -- --check
   cargo test --bin lane-router cosp::fleet::tests
   ```
2. Run offline Python adapter tests:
   ```sh
   DIFFUSER_COLAB_BIN=/nonexistent/offline-colab-only python3 -m unittest discover -s adapters/colab/tests -p "test_*.py"
   ```
3. See [docs/TEST-FIXTURES.md](docs/TEST-FIXTURES.md) for optional runtime fixtures and full integration test prerequisites.

## Pull Request Guidelines

- Keep pull requests focused on a single bug fix, adapter improvement, or documentation change.
- Do not commit secrets, API keys, credentials, or private network addresses.
- Do not add private hostnames or machine-specific worker IDs to tests or docs; use generic names such as `worker-gpu-a`.
- Add or update unit tests for routing, RPC, or adapter changes.
- Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
- Ensure CI passes before requesting review.

## Security Issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).
