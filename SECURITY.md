# Security policy

**Baysoz Probelattice** — Baysöz Labs <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | yes |
| < 1.0 | no |

## Threat model

`probelattice` is a local, offline static analyser. It reads YAML from files or stdin and
writes a report. It does **not**:

- open network sockets or resolve DNS;
- contact a Kubernetes API server or any registry;
- execute manifest content, container commands or shell strings;
- spawn subprocesses;
- read environment variables for analysis;
- write outside the explicit `--output` path.

### Assets

- The analyst's filesystem (read scope: provided paths only).
- CI integrity (exit code and SARIF output).
- The confidentiality of the manifests being inspected.

### Adversarial input

The parser is a primary attack surface. Mitigations:

- YAML is composed with `yaml.SafeLoader` and converted with a custom node walk; no
  arbitrary Python objects are constructed from YAML tags.
- Only manifests are read; the process never evaluates embedded code.
- Findings are plain data and are serialised with `json.dumps`, not string interpolation
  into executable sinks.
- Output paths are used only with `Path.write_text`; no path is derived from manifest
  content.
- Directory scans skip `.git`, `node_modules`, `vendor` and `.venv`.

### Resource exhaustion

Large or deeply nested YAML can consume CPU/memory proportional to input size. Run the
tool on trusted manifest trees and set CI timeouts as usual. There is no network or
recursive expansion beyond filesystem traversal.

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version and command used;
- a minimal reproducing manifest or input;
- observed behaviour and expected behaviour;
- impact assessment.

Do not open a public issue for security-sensitive reports. We aim to acknowledge within
72 hours and to publish a coordinated fix and advisory.

## Supply chain

- Runtime dependency: `PyYAML` only.
- Development dependencies: `pytest`, `ruff`.
- CI installs from pinned major ranges and runs `ruff` and `semgrep` security gates.
- No secrets are required to build or test.

Baysöz Labs <baysozlabs@proton.me>
