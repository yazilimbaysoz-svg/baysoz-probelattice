# Market research — why `baysoz-probelattice`

**Author:** Baysöz Labs <baysozlabs@proton.me>
**Scope:** systems-observability, SRE reliability tooling, Kubernetes probe lifecycle
**Date:** 2026-12-12

## 1. Executive summary

Kubernetes probe configuration is the highest-leverage, lowest-tooling surface in modern
systems observability. Probes are the signals the orchestration control loop uses to route
traffic and restart containers; a single misconfiguration can remove an entire deployment
from service or trigger a cluster-wide restart storm. Yet the ecosystem has strong tools
for *observing* the resulting incident (Prometheus, OpenTelemetry, Grafana, Jaeger) and
strong tools for *linting* manifests generally (kube-linter, kubeconform, datree-style
policy engines), but no focused, deterministic, offline oracle that models the **probe
lifecycle** — liveness/readiness/startup ordering, timing budgets, named-port resolution,
termination drain and Service coupling — and emits machine-checkable SARIF for CI.

`baysoz-probelattice` fills exactly that gap. It is deliberately narrow: it does not try
to validate the whole Kubernetes schema and it does not run a cluster. It answers one
question with high precision: *will these probes self-heal, or will they self-harm?*

## 2. Demand signals from the live ecosystem

Signals gathered with `gh search repos` and `gh search issues` on 2026-12-12.

### 2.1 Long-running upstream discussions

- **kubernetes/kubernetes#27114** — “LivenessProbe should start after ReadinessProbe
  Succeeded if ReadinessProbe is specified” (96 comments). The ordering and interaction of
  liveness and readiness is still a source of confusion and outage.
  <https://github.com/kubernetes/kubernetes/issues/27114>
- **kubernetes/kubernetes#89898** — “Sometime Liveness/Readiness Probes fail because of
  net/http: request canceled while waiting for connection (Client.Timeout exceeded while
  awaiting headers)” (166 comments). Probe timeout behaviour causes real, recurring
  failures. <https://github.com/kubernetes/kubernetes/issues/89898>

### 2.2 Terminating-pod and endpoint races

- **cilium/cilium#50443** — ClusterMesh EndpointSlice sync drops `ready`/`serving`/
  `terminating` conditions, so consumers route to terminating pods.
  <https://github.com/cilium/cilium/issues/50443>
- **kubernetes-sigs/agent-sandbox#2326** — requests a condition that reports “terminating
  Pod still serves its existing work”, i.e. the exact window `PL009`/`PL010` target.
  <https://github.com/kubernetes-sigs/agent-sandbox/issues/2326>
- **cloudnativelabs/kube-router#2230** — “NSC sends new connections to terminating
  endpoints even when ready endpoints exist.”
  <https://github.com/cloudnativelabs/kube-router/issues/2230>

### 2.3 Cascading readiness and restart storms

Live issue search surfaces repeated RCA reports of readiness probes taking down whole
services: readiness probes that depend on databases/Redis, single-second timeouts that
eject busy pods, and cascading restart storms. This is the failure mode `PL007`, `PL011`
and `PL014` encode.

### 2.4 Operational folklore lacks a gate

- **hjacobs/kubernetes-failure-stories** (6,221 stars) is a curated catalogue of public
  Kubernetes outages. Health-check, rollout and probe stories recur throughout.
  <https://github.com/hjacobs/kubernetes-failure-stories>

The demand is not “another observability platform”. It is a **shift-left, deterministic,
offline gate** that prevents the misconfiguration from reaching the cluster in the first
place — which is precisely how the observability ecosystem has moved for configuration:
from dashboards to policy-as-code, from post-mortems to pre-merge SARIF.

## 3. Competitive landscape

| Category | Representative tools | Strength | Gap relative to probe lifecycle |
| --- | --- | --- | --- |
| Observability platforms | Prometheus, OpenTelemetry, Grafana, Jaeger, SigNoz, VictoriaMetrics | Excellent runtime visibility | Detect symptoms after traffic is already affected; need a live cluster |
| Manifest schema/validation | kubeconform, kubeval successors | Schema correctness | No semantic probe reasoning; a schema-valid probe can still be unsafe |
| General manifest linters | kube-linter, conftest/OPA, polaris | Broad policy coverage | Probe rules are shallow; no timing budget, named-port resolution or readiness/termination race model |
| Policy-as-code | Kyverno, Gatekeeper | Admission enforcement | Cluster-side, policy-language heavy, not an offline CI oracle with SARIF fingerprints |
| Chaos/reliability testing | krkn, cloudprober, cerberus | Runtime resilience validation | Requires a running cluster and fault injection; not a static pre-merge gate |
| This project | **baysoz-probelattice** | Offline, deterministic, probe-lifecycle-specific, SARIF 2.1.0 | Deliberately narrow; not a general linter and not a runtime monitor |

The differentiating wedge is **semantic probe modelling**: applying Kubernetes defaults,
resolving named ports against declared `containerPorts`, reconciling Services to selected
workloads across namespaces, and reasoning about readiness windows versus
`terminationGracePeriodSeconds`. General linters do not do this; observability platforms
cannot do this before deployment.

## 4. Why now (2026–2027)

1. **SARIF is the default CI contract.** GitHub code scanning and most security/reliability
   pipelines ingest SARIF 2.1.0. Offline oracles that emit stable fingerprints fit the
   existing workflow with zero new services.
2. **Platform engineering budgets are tightening.** Teams want pre-merge gates that need no
   cluster, no agent and no SaaS seat. A single `PyYAML` dependency is operationally free.
3. **AI-generated manifests raise the floor of plausible-but-wrong configuration.**
   Generated YAML frequently produces schema-valid probes with unsafe timing, identical
   liveness/readiness checks, or dependency-coupled readiness. A deterministic oracle is
   the correct counterweight to probabilistic generation.
4. **Reliability is being shifted left.** SLOs, error budgets and rollout safety are moving
   into pull requests. Probe lifecycle safety is a missing, high-signal check in that set.
5. **Terminating-endpoint correctness is an active upstream area** (Cilium, Agent Sandbox,
   kube-router), confirming that the race modelled by `PL009`/`PL010` is not theoretical.

## 5. Users and jobs to be done

| User | Job |
| --- | --- |
| Platform / DevEx engineer | Add one more required check to the manifest PR pipeline |
| SRE | Prevent restart storms and rollout 5xx before they reach production |
| Application developer | Get a precise, line-anchored explanation of why a probe is unsafe |
| Security / supply-chain reviewer | Consume deterministic SARIF with fingerprints and no external calls |
| AI-agent pipeline | Gate generated manifests with a deterministic, non-LLM oracle |

## 6. Product principles

- **One job, done precisely.** Probe lifecycle only. No attempt to become a general linter.
- **Offline and deterministic.** No network, cluster, clock or randomness in analysis.
- **Evidence over opinion.** Every finding cites the parsed fields and source line.
- **Stable identity.** Fingerprints survive line movement for accurate deduplication.
- **Graceful in CI.** Clear exit codes, colours only on a TTY, SARIF/JSON on demand.

## 7. Non-goals

- Replacing schema validators, admission controllers or policy engines.
- Runtime probing, synthetic monitoring or chaos injection.
- Fetching manifests from a cluster or registry.
- Any LLM/agent inference in the analysis path.
- A dashboard or long-running service.

## 8. Success metrics

- Zero false-positive fixtures: every rule has an adversarial trigger and a clean control.
- Byte-identical output across repeated runs and machines.
- Valid SARIF 2.1.0 with rule-index integrity and line-accurate locations.
- Adoptable as a single required check with no infrastructure.
- Coverage of the probe failure modes documented in the cited upstream issues.

## 9. Positioning statement

> For platform and SRE teams shipping Kubernetes workloads, **baysoz-probelattice** is an
> offline probe-lifecycle oracle that turns unsafe liveness/readiness/startup configuration
> into deterministic, line-anchored SARIF before merge — unlike observability platforms
> that wait for runtime symptoms or general linters that cannot model probe timing,
> named-port resolution and termination races.

Baysöz Labs <baysozlabs@proton.me>
