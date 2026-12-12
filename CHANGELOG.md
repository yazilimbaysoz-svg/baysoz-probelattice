# Changelog

All notable changes to **Baysoz Probelattice** are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Baysöz Labs <baysozlabs@proton.me>

## [1.0.0] - 2026-12-12

### Added

- Offline Kubernetes probe lifecycle analysis for Deployments, StatefulSets, DaemonSets,
  ReplicaSets, ReplicationControllers, Jobs, CronJobs and Pods.
- 17 deterministic rules (`PL001`–`PL017`) covering:
  - Service targets without readiness probes;
  - missing liveness probes on long-running workloads;
  - unresolved named Service target ports and probe ports;
  - `timeoutSeconds` vs `periodSeconds`, invalid thresholds and out-of-range values;
  - liveness restarting containers before readiness (restart loops);
  - readiness windows exceeding `terminationGracePeriodSeconds`;
  - readiness without a `preStop` drain hook;
  - identical liveness/readiness targets;
  - exec probes invoking network clients;
  - readiness paths coupled to downstream dependencies;
  - aggressive liveness windows and unsupported probe handlers.
- Deterministic text, JSON (`schemaVersion` 1.0) and SARIF 2.1.0 reports.
- Line-accurate findings via safe YAML node walking with structural line maps.
- Stable `partialFingerprints` for CI deduplication.
- CLI: `--format`, `--output`, `--fail-on`, `--ignore`, `--no-color`, `--list-rules`,
  `--version`, and stdin (`-`) support.
- Exit codes: `0` pass, `1` gate failure, `2` usage/parse/IO error.
- Enterprise documentation, security policy, CI workflow and adversarial test suite.

### Security

- Analysis path performs no network, subprocess, clock or randomness operations.
- YAML is composed with `SafeLoader`; manifest content is never executed.

### Attribution

- Maintained and published by Baysöz Labs <baysozlabs@proton.me>.
