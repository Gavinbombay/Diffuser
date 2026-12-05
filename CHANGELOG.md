# Changelog

Notable changes to Diffuser are recorded here.

## [Unreleased]

### Added

- Community and repository health files: `CONTRIBUTING.md`, root `SECURITY.md`, GitHub issue templates (`bug_report.yml`, `feature_request.yml`, `benchmark_receipt.yml`), and pull request template.

## [0.3.0] - 2026-12-05

### Added

- Smart VRAM and latency aware fleet routing (`min_vram_mb` / `required_vram_bytes`
  hints, live VRAM headroom and utilization scoring, per-(worker, capability) EWMA
  latency tracking, strict GPU-before-CPU tier ordering, and durable `routing_reason`
  persistence).
- Live fleet summary in `/health`: reports fleet enablement, dispatch availability,
  worker counts by status, and the number of distinct active capabilities while
  preserving the legacy health fields.
- Qualified Intel Arc 140T NUC worker adapter for Vulkan-backed LLM inference
  (`infer.llm.140t/v1`) and status/park control (`gpu.140t.control/v1`), with
  pinned model profiles, automatic wake and idle parking, and unit tests.
- Headless Blender 4.5.16 LTS exec adapter (`render.blender.exec/v1`) for
  operator-authorized jobs, with staged inputs, bounded execution and output
  artifacts; Python bytecode caches are now ignored.

### Fixed

- `/v1/fleet/mcp` conforms to the MCP Streamable HTTP and JSON-RPC contracts,
  including protocol negotiation (2025-11-25 and 2025-06-18), notification
  responses, transport validation, and tool error handling.
- Terminal fleet job history is capped at 5,000 rows by default, configurable via
  `max_terminal_job_history_rows`. Pruning runs at startup and on job completion,
  preserves active jobs, and removes idempotent replay support for evicted jobs.

### Tests and CI

- Reconciled error catalog literals and improved missing-fixture diagnostics.
  External runtime fixtures and full-suite prerequisites are documented in
  [docs/TEST-FIXTURES.md](docs/TEST-FIXTURES.md); missing fixtures remain test
  failures.
- Added GitHub Actions CI workflow (`.github/workflows/ci.yml`) for Rust
  formatting, fleet unit tests, and the NUC Arc 140T, gamer-idle, and 52 offline
  Colab adapter unit tests (`DIFFUSER_COLAB_BIN=/nonexistent/offline-colab-only`).
