# baysoz-probelattice

**Offline Kubernetes probe lifecycle safety oracle.** Catch restart loops, cascading
readiness failures and terminating-pod traffic races **before** they page anyone —
from your manifests, in CI, with deterministic text, JSON and SARIF 2.1.0 output.

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-probelattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-probelattice/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/report-SARIF%202.1.0-orange)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![uv](https://img.shields.io/badge/built%20with-uv-6b5bd2)](https://github.com/astral-sh/uv)
[![Baysöz Labs](https://img.shields.io/badge/Baysöz%20Labs-baysozlabs%40proton.me-blueviolet)](mailto:baysozlabs@proton.me)

Maintained by **Baysöz Labs** · `baysozlabs@proton.me` · https://github.com/yazilimbaysoz-svg

---

Probes are the control plane of Kubernetes self-healing. A wrong `timeoutSeconds`, an
undeclared named port, or a readiness check that reaches a database turns a brief blip
into a cluster-wide restart storm. `probelattice` analyses the manifests you already
have, offline and deterministically, and fails the pipeline when the probe lifecycle is
unsafe.

No cluster. No network. No agents. No LLM. Pure manifest truth.

## Why this exists

- **`kubernetes/kubernetes#27114`** — liveness can restart a container before readiness
  ever succeeds (96 comments).
- **`kubernetes/kubernetes#89898`** — probe timeouts cause spurious failures and restarts
  (166 comments).
- **`cilium/cilium#50443`** and **`kubernetes-sigs/agent-sandbox#2326`** — terminating
  pods still receiving traffic is an active, real-world endpoints problem.
- **`hjacobs/kubernetes-failure-stories`** — a 6k+ star catalogue of production outages,
  many rooted in health-check and rollout behaviour.

See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the full ecosystem analysis.

## Install

```bash
# from source (recommended until the first PyPI release)
git clone https://github.com/yazilimbaysoz-svg/baysoz-probelattice.git
cd baysoz-probelattice
uv venv
uv pip install -e .

# run
uv run probelattice --version
```

Requires Python 3.11+ (tested on 3.13) and [uv](https://github.com/astral-sh/uv).
Runtime dependency: `PyYAML` only.

## Quick start

```bash
# human-readable report for a directory of manifests
probelattice ./k8s --no-color

# CI gate: fail on high-severity findings, emit SARIF to stdout
probelattice ./k8s --format sarif --fail-on high

# machine-readable JSON, write to a file
probelattice ./k8s --format json -o probelattice.json

# pipe a manifest from stdin
kubectl get deploy api -o yaml | probelattice -

# inspect the rule catalog
probelattice --list-rules
```

### Real CLI output

```text
$ probelattice tests/fixtures/restart_loop.yaml --no-color
probelattice 1.0.0 - Kubernetes probe lifecycle safety oracle
Baysöz Labs <baysozlabs@proton.me>

Scanned 1 file(s), 1 document(s), 1 workload(s), 0 service(s)

tests/fixtures/restart_loop.yaml
  HIGH PL004  Deployment/api [container=api probe=livenessProbe]  line 26
        timeoutSeconds=5 >= periodSeconds=5
        fix: Set timeoutSeconds strictly lower than periodSeconds (for example 2s and 10s).
  HIGH PL007  Deployment/api [container=api probe=livenessProbe]  line 26
        liveness delay=2s window=15s < readiness delay=30s (no startupProbe)
        fix: Add a startupProbe sized to the real worst-case boot time, or delay liveness until readiness has had a chance to succeed.
  MED  PL010  Deployment/api [container=api probe=readinessProbe]  line 35
        readinessProbe present but lifecycle.preStop is absent
        fix: Add a lifecycle.preStop hook (for example a short sleep or connection drain) to cover endpoint propagation latency.

FAIL 3 finding(s): 2 high, 1 medium, 0 low
```

## Rules

`probelattice` ships 17 deterministic rules (`PL001`–`PL017`). Each finding includes the
exact source line, the evidence that triggered it, a remediation and a stable fingerprint.

| ID | Severity | Detects |
| --- | --- | --- |
| `PL001` | high | Service targets a container with no readinessProbe |
| `PL002` | medium | Long-running container has no livenessProbe |
| `PL003` | high | Service named targetPort is not declared by the selected workload |
| `PL004` | high | Probe `timeoutSeconds` is not shorter than `periodSeconds` |
| `PL005` | high | Liveness/startup `successThreshold` is not 1 |
| `PL006` | high | Probe timing values are below Kubernetes minimums |
| `PL007` | high | Liveness window can expire before the container is ready |
| `PL008` | low | `startupProbe` combined with non-zero liveness `initialDelaySeconds` |
| `PL009` | high | Readiness window exceeds `terminationGracePeriodSeconds` |
| `PL010` | medium | Readiness probe without a `preStop` drain hook |
| `PL011` | medium | Liveness and readiness probes are identical |
| `PL012` | high | Probe references an undeclared named port |
| `PL013` | low | Exec probe invokes a network client that can exceed the timeout |
| `PL014` | low | Readiness path suggests a downstream dependency check |
| `PL015` | high | Probe defines no supported handler |
| `PL016` | low | Liveness failure window is very aggressive |
| `PL017` | high | Probe or Service uses an out-of-range port |

Full descriptions and remediations live in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Architecture

```text
manifests ──▶ loader.py ──▶ extract.py ──▶ rules.py ──▶ report.py
              (YAML +        (Inventory:      (17 rules,     (text /
               line maps)     workloads,       evidence,      JSON /
                              services)        fingerprints)  SARIF 2.1.0)
```

- **Offline and deterministic** — no network, no clock, no randomness in output.
- **Line-accurate** — a custom node walk keeps every finding anchored to its YAML line.
- **Cross-resource aware** — Services are reconciled against the workloads they select.
- **CI-native** — SARIF 2.1.0 for GitHub code scanning, stable fingerprints for dedup.

Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the data model and invariants.

## CI integration

```yaml
name: probelattice
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  probes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
      - run: uv pip install --system baysoz-probelattice
      - run: probelattice ./k8s --format sarif -o probelattice.sarif --fail-on high
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: probelattice.sarif
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings at or above `--fail-on` (default: `high`) |
| `1` | At least one finding at or above the gate threshold |
| `2` | Usage error, unreadable file, or invalid YAML |

## Security

`probelattice` never connects to a cluster or the network, never executes manifest
content, and parses YAML with `yaml.compose_all` + a safe node walk. See
[`SECURITY.md`](SECURITY.md) for the threat model and disclosure process.

## License

MIT © Baysöz Labs <baysozlabs@proton.me>. See [`LICENSE`](LICENSE).
