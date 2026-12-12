# Architecture

**Baysoz Probelattice** — Kubernetes probe lifecycle safety oracle.
Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg/baysoz-probelattice

This document defines the module boundaries, data model, invariants and the full rule
catalog. It is the implementation contract for contributors and the anchor target for
SARIF `helpUri` links.

## 1. Design goals

1. **Offline by construction.** No network calls, no cluster access, no telemetry, no
   local models. The only inputs are manifest bytes on disk or stdin.
2. **Deterministic output.** Identical input yields byte-identical text, JSON and SARIF.
   No timestamps, no randomness, no dependency on filesystem iteration order.
3. **Grounded findings.** Every finding is derived from parsed manifest fields and cites
   the exact evidence and source line. No speculative "AI" verdicts.
4. **CI-native.** SARIF 2.1.0 with stable `partialFingerprints`, deterministic ordering
   and severity-to-level mapping compatible with GitHub code scanning.
5. **Small dependency surface.** `PyYAML` at runtime; `pytest` and `ruff` for development.

## 2. Module graph

```text
cli.py
 ├─ loader.py     read files, compose YAML, build per-document line maps
 ├─ extract.py    convert documents into Workload/Service/Container/Probe objects
 ├─ rules.py      evaluate 17 deterministic rules + rule metadata
 └─ report.py     render text / JSON / SARIF 2.1.0
model.py          dataclasses, Severity, Finding
errors.py         ManifestError, UsageError, ProbelatticeError
```

Dependency direction is one-way: `cli → {loader, extract, rules, report} → model`.
`report` also reads `rules.RULES` for SARIF rule descriptors. There are no cycles.

## 3. Loading and line tracking

`loader.parse_documents` uses `yaml.compose_all(..., Loader=yaml.SafeLoader)` to obtain a
node graph instead of plain Python dicts. A recursive converter produces normal Python
objects **and** a `lines` map keyed by structural path:

```python
("spec", "template", "spec", "containers", 0, "livenessProbe") -> 26
```

The converter resolves scalar tags (`null`, `bool`, `int`, `float`, `str`), supports YAML
merge keys (`<<`) and never constructs arbitrary Python objects. `Document.line_for`
walks up the path until it finds the nearest known line, so a finding on a container
whose probe path is absent still reports the container line.

## 4. Data model

| Type | Meaning |
| --- | --- |
| `Document` | One YAML document plus its path→line map |
| `Inventory` | Deterministically sorted workloads, services and counters |
| `Workload` | Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob or Pod |
| `Container` | Name, image, declared `containerPorts`, probes, `preStop` presence |
| `Probe` | Handler (`httpGet`/`tcpSocket`/`grpc`/`exec`), target, timings with Kubernetes defaults applied |
| `Service` | Namespace, selector, target ports |
| `Finding` | Rule id, severity, source line, resource, container, probe, evidence, remediation, fingerprint |

Kubernetes probe defaults are applied during extraction: `initialDelaySeconds=0`,
`periodSeconds=10`, `timeoutSeconds=1`, `successThreshold=1`, `failureThreshold=3`.
`terminationGracePeriodSeconds` defaults to `30`.

### Fingerprints

```text
sha256(rule_id | source | resource | container | probe | evidence)[:16]
```

Fingerprints are stable across line movement and process restarts, which lets code
scanning deduplicate recurring findings without suppressing genuine regressions.

## 5. Evaluation invariants

- **Deterministic order.** Findings sort by `(source, line, rule_id, resource, container,
  probe, evidence)`. Inventory sorts workloads and services by `(source, namespace, kind,
  name)`.
- **No duplicate findings.** Fingerprints are unique per emitted finding.
- **Ignored rules are never evaluated into output.** `--ignore` is validated against the
  catalog; unknown IDs are a usage error (`exit 2`).
- **No mutation of input.** All model objects are rebuilt per run.
- **Service/workload coupling is namespace-scoped** and requires a non-empty selector that
  is a subset of the workload's pod-template labels.

## 6. Rule catalog

Each rule has a stable ID, a machine name and a severity. Descriptions below are the
canonical reference linked from SARIF `helpUri` fragments.

### PL001 — service-target-without-readiness (high)

A Service selector matches a workload container that exposes the targeted port but has no
`readinessProbe`. Kubernetes marks the pod Ready as soon as the container starts, so
traffic arrives before the app can serve it. Fix: add a readiness probe on the serving
port, independent of downstream dependencies.

### PL002 — long-running-without-liveness (medium)

A long-running workload container (Deployment, StatefulSet, DaemonSet, ReplicaSet,
ReplicationController, Pod) has no `livenessProbe`, so a wedged process is never
restarted. Fix: add a dependency-free liveness probe and a startup probe for slow boots.

### PL003 — service-named-target-unresolved (high)

A Service targets a named `targetPort` that no selected container declares in
`containerPorts`. Named ports resolve against declared ports, so endpoints never become
ready. Fix: declare the named port or use a declared numeric port.

### PL004 — probe-timeout-not-shorter-than-period (high)

`timeoutSeconds >= periodSeconds`. Kubernetes requires the timeout to be shorter than the
period; overlapping probe executions make results unreliable. Fix: use e.g. timeout 2s,
period 10s.

### PL005 — liveness-or-startup-success-threshold (high)

`successThreshold != 1` on a liveness or startup probe. The API requires exactly 1. Fix:
set `successThreshold: 1`.

### PL006 — probe-invalid-timing (high)

Any probe timing below its minimum: `initialDelaySeconds < 0`, `periodSeconds < 1`,
`timeoutSeconds < 1`, `failureThreshold < 1`, or `successThreshold < 1`. Fix: use valid
Kubernetes values.

### PL007 — liveness-may-restart-before-ready (high)

Without a `startupProbe`, liveness starts before readiness (or its failure window expires
before the readiness delay). A healthy but still-initialising container is restarted,
producing a restart loop. Fix: add a startup probe sized to worst-case boot time, or delay
liveness until readiness can succeed.

### PL008 — startup-probe-with-liveness-delay (low)

A `startupProbe` is present while `livenessProbe.initialDelaySeconds > 0`. The startup
probe already gates liveness; the extra delay duplicates the gate and hides the real
budget. Fix: set liveness `initialDelaySeconds` to 0 when a startup probe exists.

### PL009 — readiness-window-exceeds-grace-period (high)

`periodSeconds * failureThreshold` for readiness exceeds `terminationGracePeriodSeconds`.
A terminating pod can still be marked Ready while being killed, causing resets and 5xx.
Fix: shorten the readiness window and add a `preStop` drain.

### PL010 — readiness-without-prestop (medium)

A readiness probe exists but `lifecycle.preStop` is absent. Endpoint removal is
asynchronous, so the pod can receive traffic after shutdown begins. Fix: add a short
`preStop` drain or sleep.

### PL011 — liveness-readiness-identical (medium)

Liveness and readiness share the same handler, port and path. A transient dependency blip
then triggers restarts instead of temporary endpoint removal. Fix: use a dependency-free
liveness signal and a local readiness signal.

### PL012 — named-probe-port-unresolved (high)

A probe targets a named port absent from the container's declared `containerPorts`. The
probe can never connect, so the container appears permanently unhealthy. Fix: declare the
named port or use a numeric port.

### PL013 — exec-probe-network-tool (low)

An `exec` probe invokes a network client (`curl`, `psql`, `redis-cli`, …). Slow clients can
outlive `timeoutSeconds`, leak processes and amplify load under failure. Fix: bound the
client timeout or prefer `httpGet`/`tcpSocket`/`grpc`.

### PL014 — readiness-depends-on-downstream (low)

The readiness path contains dependency tokens such as `db`, `redis`, `cache`, `downstream`
or `deep`. Readiness then propagates downstream failures and can cascade into an outage.
Fix: keep readiness local; expose deep health separately.

### PL015 — probe-handler-unsupported (high)

The probe block has no `httpGet`, `tcpSocket`, `grpc` or `exec` handler. The API rejects
such a probe. Fix: define exactly one supported handler.

### PL016 — aggressive-liveness-window (low)

The liveness failure window (`periodSeconds * failureThreshold`) is ≤ 5s without a startup
probe. Short transient stalls then restart healthy containers. Fix: widen the window or add
a startup probe.

### PL017 — port-out-of-range (high)

A numeric probe port or Service `targetPort` is outside `1..65535`. Fix: use a valid port.

## 7. Rendering

### Text

Human-readable: attribution header, scan counters, per-file findings with severity, rule
id, resource, container/probe context, evidence, remediation and a `PASS`/`FAIL` verdict.
ANSI colour is emitted only when stdout is a TTY and `--no-color` is not set.

### JSON

Schema version `1.0` with `tool` (name, version, vendor, email, homepage), `summary`
counters and the ordered `findings` array. No timestamp field, preserving determinism.

### SARIF 2.1.0

- `tool.driver.rules` contains **all** catalog rules sorted by ID.
- Each result references `ruleId` and the matching `ruleIndex`.
- Severity maps to `error`/`warning`/`note`.
- `locations[].physicalLocation.region.startLine` carries the tracked line.
- `partialFingerprints["probelattice/v1"]` carries the stable fingerprint.
- `invocations[0].executionSuccessful` is `true`; organization is `Baysöz Labs`.

## 8. CLI contract

| Flag | Behaviour |
| --- | --- |
| `PATH...` | Files or directories; `-` reads one manifest from stdin |
| `--format {text,json,sarif}` | Output format (default `text`) |
| `-o/--output FILE` | Write report to a file instead of stdout |
| `--fail-on {none,low,medium,high}` | Exit gate (default `high`) |
| `--ignore RULES` | Comma-separated rule IDs, repeatable |
| `--no-color` | Disable ANSI colour |
| `--list-rules` | Print the catalog and exit 0 |
| `--version` | Print version + Baysöz Labs attribution |

Exit codes: `0` gate passed, `1` gate failed, `2` usage/parse/IO error.

## 9. Performance and safety

- Linear in total YAML size; rule evaluation is a single pass per workload plus a
  service×workload reconciliation bounded by manifest count.
- No recursion over the filesystem beyond `rglob`, with `.git`, `node_modules`, `vendor`
  and `.venv` skipped.
- YAML is composed with `SafeLoader`; no object construction from tags.
- Manifest content is never executed.
- No sockets, subprocesses, clocks or randomness are used in the analysis path.

## 10. Testing strategy

`tests/test_probelattice.py` covers, for every rule, an adversarial fixture that triggers
exactly that rule and clean fixtures that trigger none. Additional coverage includes line
tracking, multi-document inventories, JSON/SARIF shape, rule-index integrity, exit codes,
ignores, stdin, output files, deterministic fingerprints and a source scan proving the
analysis path contains no network or subprocess imports.

Baysöz Labs <baysozlabs@proton.me>
