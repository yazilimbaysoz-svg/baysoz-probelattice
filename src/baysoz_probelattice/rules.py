"""Deterministic probe-lifecycle rule engine.

Every rule is grounded in the submitted manifests only: no network access, no
cluster connection, no heuristics that are not echoed explicitly in the finding
evidence. Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from .loader import Document
from .model import Container, Finding, Inventory, Path, Severity

NETWORK_TOOLS = frozenset(
    {
        "curl",
        "wget",
        "nc",
        "netcat",
        "grpcurl",
        "psql",
        "pg_isready",
        "mysql",
        "mysqladmin",
        "mongosh",
        "mongo",
        "redis-cli",
        "kafka-topics",
        "kafkacat",
    }
)
DEPENDENCY_TOKENS = frozenset(
    {
        "db",
        "database",
        "sql",
        "redis",
        "cache",
        "kafka",
        "rabbit",
        "rabbitmq",
        "downstream",
        "upstream",
        "dependency",
        "dependencies",
        "deep",
        "external",
    }
)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    name: str
    severity: Severity
    title: str
    description: str
    remediation: str
    tags: tuple[str, ...]


RULES: dict[str, RuleMeta] = {
    "PL001": RuleMeta(
        rule_id="PL001",
        name="service-target-without-readiness",
        severity=Severity.HIGH,
        title="Service targets a container with no readinessProbe",
        description=(
            "A Service selector matches a workload container that exposes the targeted port "
            "but defines no readinessProbe. Kubernetes marks the pod Ready as soon as the "
            "container starts, so traffic is routed before the application can serve it."
        ),
        remediation=(
            "Add a readinessProbe that verifies the application can serve traffic on the "
            "targeted port, independent of slow downstream dependencies."
        ),
        tags=("availability", "readiness", "traffic"),
    ),
    "PL002": RuleMeta(
        rule_id="PL002",
        name="long-running-without-liveness",
        severity=Severity.MEDIUM,
        title="Long-running container has no livenessProbe",
        description=(
            "The container is part of a long-running workload but defines no livenessProbe. "
            "A wedged process therefore never gets restarted by the kubelet, creating a "
            "silent availability and observability blind spot."
        ),
        remediation=(
            "Add a livenessProbe that detects deadlocks or unrecoverable states and pair it "
            "with a startupProbe when initialisation is slow."
        ),
        tags=("availability", "liveness", "self-healing"),
    ),
    "PL003": RuleMeta(
        rule_id="PL003",
        name="service-named-target-unresolved",
        severity=Severity.HIGH,
        title="Service targetPort name is not declared by the selected workload",
        description=(
            "A Service targets a named port that no selected container declares in its "
            "containerPorts. Named target ports are resolved against declared container "
            "ports, so endpoints can never become ready."
        ),
        remediation=(
            "Declare the named containerPort on the serving container or change the Service "
            "targetPort to a declared name or numeric port."
        ),
        tags=("availability", "service", "ports"),
    ),
    "PL004": RuleMeta(
        rule_id="PL004",
        name="probe-timeout-not-shorter-than-period",
        severity=Severity.HIGH,
        title="Probe timeoutSeconds is not shorter than periodSeconds",
        description=(
            "Kubernetes requires timeoutSeconds to be shorter than periodSeconds. When the "
            "timeout equals or exceeds the period, probe executions overlap and results "
            "become unreliable, producing false failures and unnecessary restarts."
        ),
        remediation=(
            "Set timeoutSeconds strictly lower than periodSeconds (for example 2s and 10s)."
        ),
        tags=("reliability", "probe-timing", "liveness"),
    ),
    "PL005": RuleMeta(
        rule_id="PL005",
        name="liveness-or-startup-success-threshold",
        severity=Severity.HIGH,
        title="Liveness or startup probe uses successThreshold other than 1",
        description=(
            "The Kubernetes API requires successThreshold to be exactly 1 for liveness and "
            "startup probes. Any other value is rejected by the API server or breaks probe "
            "semantics across tooling."
        ),
        remediation="Set successThreshold: 1 on livenessProbe and startupProbe.",
        tags=("reliability", "probe-timing", "api-validation"),
    ),
    "PL006": RuleMeta(
        rule_id="PL006",
        name="probe-invalid-timing",
        severity=Severity.HIGH,
        title="Probe contains an out-of-range timing value",
        description=(
            "One or more probe timing fields are below their Kubernetes minimums. Invalid "
            "values are rejected by the API server or silently alter restart behavior."
        ),
        remediation=(
            "Use initialDelaySeconds >= 0, periodSeconds >= 1, timeoutSeconds >= 1, "
            "failureThreshold >= 1 and successThreshold >= 1."
        ),
        tags=("reliability", "probe-timing", "api-validation"),
    ),
    "PL007": RuleMeta(
        rule_id="PL007",
        name="liveness-may-restart-before-ready",
        severity=Severity.HIGH,
        title="Liveness window can expire before the container is ready",
        description=(
            "Without a startupProbe, a livenessProbe that starts before the readinessProbe "
            "(or whose failure window expires before the readiness delay) can restart a "
            "healthy but still-initialising container, causing a restart loop and outage."
        ),
        remediation=(
            "Add a startupProbe sized to the real worst-case boot time, or delay liveness "
            "until readiness has had a chance to succeed."
        ),
        tags=("restart-loop", "startup", "availability"),
    ),
    "PL008": RuleMeta(
        rule_id="PL008",
        name="startup-probe-with-liveness-delay",
        severity=Severity.LOW,
        title="startupProbe is combined with a non-zero liveness initialDelaySeconds",
        description=(
            "A startupProbe already suppresses liveness and readiness checks during "
            "initialisation. Keeping a non-zero liveness initialDelaySeconds duplicates the "
            "gate and obscures the real boot-time budget."
        ),
        remediation="Set livenessProbe.initialDelaySeconds to 0 when a startupProbe is present.",
        tags=("reliability", "startup", "clarity"),
    ),
    "PL009": RuleMeta(
        rule_id="PL009",
        name="readiness-window-exceeds-grace-period",
        severity=Severity.HIGH,
        title="Readiness failure window exceeds terminationGracePeriodSeconds",
        description=(
            "The readiness failure window (periodSeconds * failureThreshold) is longer than "
            "terminationGracePeriodSeconds. A terminating pod can therefore still be marked "
            "Ready while it is being killed, producing connection resets and 5xx errors."
        ),
        remediation=(
            "Reduce the readiness failure window below terminationGracePeriodSeconds and add "
            "a preStop hook to drain connections."
        ),
        tags=("termination", "traffic", "availability"),
    ),
    "PL010": RuleMeta(
        rule_id="PL010",
        name="readiness-without-prestop",
        severity=Severity.MEDIUM,
        title="Container has a readinessProbe but no preStop hook",
        description=(
            "Endpoint removal is asynchronous. Without a preStop hook that drains or sleeps, "
            "a pod can receive traffic after it starts shutting down, causing avoidable "
            "errors during rollouts and scale-down."
        ),
        remediation=(
            "Add a lifecycle.preStop hook (for example a short sleep or connection drain) to "
            "cover endpoint propagation latency."
        ),
        tags=("termination", "rollout", "traffic"),
    ),
    "PL011": RuleMeta(
        rule_id="PL011",
        name="liveness-readiness-identical",
        severity=Severity.MEDIUM,
        title="Liveness and readiness probes are identical",
        description=(
            "The liveness and readiness probes use the same handler, port and path. This "
            "conflates liveness with traffic readiness, so a transient dependency blip can "
            "trigger restarts instead of temporarily removing the pod from endpoints."
        ),
        remediation=(
            "Use a dependency-free liveness signal and a readiness signal that reflects "
            "local traffic-serving capability."
        ),
        tags=("reliability", "liveness", "readiness"),
    ),
    "PL012": RuleMeta(
        rule_id="PL012",
        name="named-probe-port-unresolved",
        severity=Severity.HIGH,
        title="Probe references a named port the container does not declare",
        description=(
            "The probe targets a named port that is absent from the container's declared "
            "containerPorts. Named ports are resolved against declared ports, so the probe "
            "can never connect and the container is treated as permanently unhealthy."
        ),
        remediation=(
            "Declare the named containerPort on the container or switch the probe to a "
            "declared numeric port."
        ),
        tags=("availability", "probe-target", "ports"),
    ),
    "PL013": RuleMeta(
        rule_id="PL013",
        name="exec-probe-network-tool",
        severity=Severity.LOW,
        title="Exec probe invokes a network client that may exceed timeoutSeconds",
        description=(
            "The exec probe runs a network client such as curl, psql or redis-cli. If that "
            "client outlives timeoutSeconds, each probe leaks a process and the container "
            "can accumulate load under failure."
        ),
        remediation=(
            "Give the client an explicit connect timeout shorter than timeoutSeconds, or "
            "prefer an httpGet, tcpSocket or grpc probe."
        ),
        tags=("reliability", "exec", "timeout"),
    ),
    "PL014": RuleMeta(
        rule_id="PL014",
        name="readiness-depends-on-downstream",
        severity=Severity.LOW,
        title="Readiness probe path suggests a downstream dependency check",
        description=(
            "The readiness probe path contains dependency-related tokens. Readiness checks "
            "that reach databases or downstream services propagate their failures to the "
            "whole deployment and can cascade into a full outage."
        ),
        remediation=(
            "Keep readiness local to the pod. Report downstream health through metrics or a "
            "separate deep-health endpoint that is not used for readiness."
        ),
        tags=("cascading-failure", "readiness", "dependencies"),
    ),
    "PL015": RuleMeta(
        rule_id="PL015",
        name="probe-handler-unsupported",
        severity=Severity.HIGH,
        title="Probe defines no supported handler",
        description=(
            "The probe block does not contain an httpGet, tcpSocket, grpc or exec handler. "
            "The Kubernetes API rejects such a probe, so the intended safety gate never runs."
        ),
        remediation="Define exactly one supported probe handler.",
        tags=("api-validation", "probe-target"),
    ),
    "PL016": RuleMeta(
        rule_id="PL016",
        name="aggressive-liveness-window",
        severity=Severity.LOW,
        title="Liveness failure window is very aggressive",
        description=(
            "The liveness failure window (periodSeconds * failureThreshold) is five seconds "
            "or less and no startupProbe is present. Short transient stalls then trigger "
            "restarts that turn a brief hiccup into an outage."
        ),
        remediation=(
            "Widen the liveness window or add a startupProbe so transient stalls do not "
            "restart healthy containers."
        ),
        tags=("restart-loop", "liveness", "reliability"),
    ),
    "PL017": RuleMeta(
        rule_id="PL017",
        name="port-out-of-range",
        severity=Severity.HIGH,
        title="Probe or Service uses an out-of-range port",
        description=(
            "A numeric probe port or Service targetPort is outside the valid range 1-65535. "
            "The API server rejects the resource or the probe can never connect."
        ),
        remediation="Use a port number between 1 and 65535.",
        tags=("api-validation", "ports"),
    ),
}


def _matches(selector: dict[str, str], labels: dict[str, str]) -> bool:
    return bool(selector) and all(labels.get(key) == value for key, value in selector.items())


def _serves(target_ports: list[int | str], container: Container) -> bool:
    for target in target_ports:
        if isinstance(target, int) and target in container.port_numbers:
            return True
        if isinstance(target, str) and target in container.port_names:
            return True
    return False


def _tokenise(path: str) -> set[str]:
    cleaned = path.replace("?", "/").replace("=", "/").replace("_", "/").replace("-", "/")
    return {token.lower() for token in cleaned.split("/") if token}


class _LineResolver:
    def __init__(self, documents: list[Document]) -> None:
        self._documents = {(doc.source, doc.index): doc for doc in documents}

    def line(self, source: str, document_index: int, path: Path) -> int:
        document = self._documents.get((source, document_index))
        if document is None:
            return 1
        return document.line_for(path)


def _fingerprint(
    rule_id: str,
    source: str,
    resource: str,
    container: str,
    probe: str,
    evidence: str,
) -> str:
    raw = "|".join((rule_id, source, resource, container, probe, evidence))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def evaluate(
    inventory: Inventory,
    documents: list[Document],
    ignored: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Evaluate all rules and return deterministically ordered findings."""
    resolver = _LineResolver(documents)
    findings: list[Finding] = []

    def add(
        rule_id: str,
        source: str,
        document_index: int,
        path: Path,
        resource: str,
        evidence: str,
        container: str | None = None,
        probe: str | None = None,
    ) -> None:
        if rule_id in ignored:
            return
        meta = RULES[rule_id]
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=meta.severity,
                title=meta.title,
                message=meta.description,
                remediation=meta.remediation,
                source=source,
                line=resolver.line(source, document_index, path),
                resource=resource,
                container=container,
                probe=probe,
                evidence=evidence,
                fingerprint=_fingerprint(
                    rule_id, source, resource, container or "", probe or "", evidence
                ),
            )
        )

    for workload in inventory.workloads:
        resource = f"{workload.kind}/{workload.name}"
        for container in workload.containers:
            probes = container.probes
            liveness = container.probe("livenessProbe")
            readiness = container.probe("readinessProbe")
            startup = container.probe("startupProbe")

            if workload.long_running and liveness is None:
                add(
                    "PL002",
                    workload.source,
                    workload.document_index,
                    container.line_path,
                    resource,
                    f"container {container.name!r} declares no livenessProbe",
                    container=container.name,
                )

            for probe in probes.values():
                if probe.handler == "unknown":
                    add(
                        "PL015",
                        workload.source,
                        workload.document_index,
                        probe.line_path,
                        resource,
                        f"{probe.kind} defines no supported handler",
                        container=container.name,
                        probe=probe.kind,
                    )
                if probe.period > 0 and probe.timeout >= probe.period:
                    add(
                        "PL004",
                        workload.source,
                        workload.document_index,
                        probe.line_path,
                        resource,
                        f"timeoutSeconds={probe.timeout} >= periodSeconds={probe.period}",
                        container=container.name,
                        probe=probe.kind,
                    )
                if probe.kind in {"livenessProbe", "startupProbe"} and probe.success_threshold != 1:
                    add(
                        "PL005",
                        workload.source,
                        workload.document_index,
                        probe.line_path,
                        resource,
                        f"successThreshold={probe.success_threshold} (must be 1)",
                        container=container.name,
                        probe=probe.kind,
                    )
                problems: list[str] = []
                if probe.initial_delay < 0:
                    problems.append(f"initialDelaySeconds={probe.initial_delay}")
                if probe.period < 1:
                    problems.append(f"periodSeconds={probe.period}")
                if probe.timeout < 1:
                    problems.append(f"timeoutSeconds={probe.timeout}")
                if probe.failure_threshold < 1:
                    problems.append(f"failureThreshold={probe.failure_threshold}")
                if probe.success_threshold < 1:
                    problems.append(f"successThreshold={probe.success_threshold}")
                if problems:
                    add(
                        "PL006",
                        workload.source,
                        workload.document_index,
                        probe.line_path,
                        resource,
                        "; ".join(problems),
                        container=container.name,
                        probe=probe.kind,
                    )
                if probe.uses_named_port and probe.port not in container.port_names:
                    add(
                        "PL012",
                        workload.source,
                        workload.document_index,
                        probe.line_path,
                        resource,
                        f"{probe.kind} port {probe.port!r} not in {sorted(container.port_names)}",
                        container=container.name,
                        probe=probe.kind,
                    )
                if isinstance(probe.port, int) and not 1 <= probe.port <= 65535:
                    add(
                        "PL017",
                        workload.source,
                        workload.document_index,
                        probe.line_path,
                        resource,
                        f"{probe.kind} port={probe.port}",
                        container=container.name,
                        probe=probe.kind,
                    )
                if probe.handler == "exec" and probe.command:
                    tokens: set[str] = set()
                    for command in probe.command:
                        for chunk in command.replace("|", " ").split():
                            tokens.add(chunk.rsplit("/", 1)[-1].strip("'\""))
                    tools = sorted(tokens & NETWORK_TOOLS)
                    if tools:
                        add(
                            "PL013",
                            workload.source,
                            workload.document_index,
                            probe.line_path,
                            resource,
                            f"exec probe invokes {', '.join(tools)}",
                            container=container.name,
                            probe=probe.kind,
                        )

            if (
                startup is None
                and liveness is not None
                and readiness is not None
                and readiness.initial_delay > 0
                and (
                    liveness.initial_delay < readiness.initial_delay
                    or liveness.failure_window <= readiness.initial_delay
                )
            ):
                add(
                    "PL007",
                    workload.source,
                    workload.document_index,
                    liveness.line_path,
                    resource,
                    (
                        f"liveness delay={liveness.initial_delay}s "
                        f"window={liveness.failure_window}s < "
                        f"readiness delay={readiness.initial_delay}s (no startupProbe)"
                    ),
                    container=container.name,
                    probe="livenessProbe",
                )

            if startup is not None and liveness is not None and liveness.initial_delay > 0:
                add(
                    "PL008",
                    workload.source,
                    workload.document_index,
                    liveness.line_path,
                    resource,
                    (
                        "startupProbe present with liveness "
                        f"initialDelaySeconds={liveness.initial_delay}"
                    ),
                    container=container.name,
                    probe="livenessProbe",
                )

            if readiness is not None and readiness.failure_window > workload.grace_period:
                add(
                    "PL009",
                    workload.source,
                    workload.document_index,
                    readiness.line_path,
                    resource,
                    (
                        f"readiness window={readiness.failure_window}s > "
                        f"terminationGracePeriodSeconds={workload.grace_period}"
                    ),
                    container=container.name,
                    probe="readinessProbe",
                )

            if readiness is not None and not container.has_prestop:
                add(
                    "PL010",
                    workload.source,
                    workload.document_index,
                    readiness.line_path,
                    resource,
                    "readinessProbe present but lifecycle.preStop is absent",
                    container=container.name,
                    probe="readinessProbe",
                )

            if (
                liveness is not None
                and readiness is not None
                and liveness.signature() == readiness.signature()
            ):
                add(
                    "PL011",
                    workload.source,
                    workload.document_index,
                    liveness.line_path,
                    resource,
                    f"identical target {liveness.signature()[0]}:{liveness.signature()[1]}",
                    container=container.name,
                    probe="livenessProbe",
                )

            if readiness is not None and readiness.handler == "httpGet" and readiness.path:
                overlap = sorted(_tokenise(readiness.path) & DEPENDENCY_TOKENS)
                if overlap:
                    add(
                        "PL014",
                        workload.source,
                        workload.document_index,
                        readiness.line_path,
                        resource,
                        f"readiness path {readiness.path!r} contains {', '.join(overlap)}",
                        container=container.name,
                        probe="readinessProbe",
                    )

            if (
                liveness is not None
                and startup is None
                and 0 < liveness.failure_window <= 5
            ):
                add(
                    "PL016",
                    workload.source,
                    workload.document_index,
                    liveness.line_path,
                    resource,
                    (
                        f"liveness failure window={liveness.failure_window}s "
                        f"(period={liveness.period}s, threshold={liveness.failure_threshold})"
                    ),
                    container=container.name,
                    probe="livenessProbe",
                )

    for service in inventory.services:
        if not service.selector:
            continue
        for workload in inventory.workloads:
            if workload.namespace != service.namespace:
                continue
            if not _matches(service.selector, workload.labels):
                continue
            service_resource = f"Service/{service.name}"
            for container in workload.containers:
                serves = _serves(service.target_ports, container)
                if serves and container.probe("readinessProbe") is None:
                    add(
                        "PL001",
                        service.source,
                        service.document_index,
                        container.line_path,
                        service_resource,
                        (
                            f"selector {service.selector} matches {workload.kind}/{workload.name} "
                            f"container {container.name!r} with no readinessProbe"
                        ),
                        container=container.name,
                    )
            for target in service.target_ports:
                if isinstance(target, str) and not any(
                    target in container.port_names for container in workload.containers
                ):
                    add(
                        "PL003",
                        service.source,
                        service.document_index,
                        service.line_path,
                        service_resource,
                        (
                            f"targetPort {target!r} not declared by "
                            f"{workload.kind}/{workload.name}"
                        ),
                    )
                if isinstance(target, int) and not 1 <= target <= 65535:
                    add(
                        "PL017",
                        service.source,
                        service.document_index,
                        service.line_path,
                        service_resource,
                        f"targetPort={target}",
                    )

    findings.sort(
        key=lambda item: (
            item.source,
            item.line,
            item.rule_id,
            item.resource,
            item.container or "",
            item.probe or "",
            item.evidence,
        )
    )
    return findings
