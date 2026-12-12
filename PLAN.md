# Plan

**Baysoz Probelattice** — Kubernetes probe lifecycle safety oracle.
Baysöz Labs <baysozlabs@proton.me>

## Objective

Ship a production-grade, offline, deterministic CLI/library that detects unsafe
liveness/readiness/startup configuration in Kubernetes manifests and emits text, JSON and
SARIF 2.1.0 for CI. No cluster, no network, no LLM, one runtime dependency.

## Delivery plan

### Phase 1 — Foundations (complete)

- [x] Repository, MIT license and Baysöz Labs attribution everywhere.
- [x] `pyproject.toml` with hatchling build, console scripts, typed package.
- [x] YAML loader with safe node walk and structural line maps.
- [x] Inventory extraction with Kubernetes probe defaults.
- [x] Data model and error taxonomy.

### Phase 2 — Rule engine (complete)

- [x] 17 deterministic rules (`PL001`–`PL017`) covering Service coupling, probe timing,
  named-port resolution, restart loops, readiness/termination races and exec timeouts.
- [x] Cross-namespace Service↔Workload reconciliation.
- [x] Stable fingerprints and deterministic finding order.
- [x] Stable rule catalog with remediation text.

### Phase 3 — Reporting and CLI (complete)

- [x] Text report with PASS/FAIL verdict and remediation.
- [x] JSON report (schema `1.0`, no timestamps).
- [x] SARIF 2.1.0 with full rule descriptors and rule-index integrity.
- [x] `--format`, `--output`, `--fail-on`, `--ignore`, `--no-color`, `--list-rules`,
  `--version`, stdin support, exit codes `0/1/2`.

### Phase 4 — Quality gates (complete when green)

- [x] Adversarial fixture per rule plus clean controls.
- [x] End-to-end CLI tests (JSON/SARIF, exit codes, ignores, stdin, files, dirs, errors).
- [x] Determinism and no-network/no-subprocess source assertions.
- [x] `uv run pytest -q` green (34 tests).
- [x] `ruff check --select E,F,W,S,B .` zero findings.
- [x] `semgrep --config p/default --error .` zero findings.

### Phase 5 — Grand Jury and release (done at release time)

- [x] Live adversarial run against synthesized broken manifests (all 17 rules).
- [x] Verify no stubs, no hallucinations, rule ids match output.
- [ ] Publish to `yazilimbaysoz-svg/baysoz-probelattice` with description and topics.
- [ ] Emit `.factory-result.json` in the showcase workspace.

## Backlog (post 1.0)

- OpenShift `Route` and Gateway API `HTTPRoute` traffic coupling.
- Init-container and sidecar-aware probe budgets.
- Optional `--baseline` to diff against a previous SARIF report.
- Homebrew/apt packaging and a PyPI trusted-publisher release.
- Configurable rule severity profiles.

## Definition of done

A change is done only when: tests pass, ruff and semgrep are clean, the CLI runs against
adversarial fixtures with evidence-bearing findings, documentation matches behaviour, and
all public artefacts attribute Baysöz Labs.

Baysöz Labs <baysozlabs@proton.me>
