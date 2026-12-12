"""Core data model for Baysoz Probelattice.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

Path = tuple[str | int, ...]


class Severity(str, Enum):
    """Finding severity ordered from least to most urgent."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
}


def severity_from_name(name: str) -> Severity:
    """Parse a severity name case-insensitively."""
    try:
        return Severity(name.strip().lower())
    except ValueError as exc:
        raise ValueError(f"unknown severity: {name!r}") from exc


@dataclass(frozen=True)
class Probe:
    """A parsed Kubernetes probe definition with defaults applied."""

    kind: str
    handler: str
    port: int | str | None
    path: str | None
    command: tuple[str, ...]
    initial_delay: int
    period: int
    timeout: int
    success_threshold: int
    failure_threshold: int
    line_path: Path

    @property
    def failure_window(self) -> int:
        return self.period * self.failure_threshold

    @property
    def uses_named_port(self) -> bool:
        return isinstance(self.port, str)

    def signature(self) -> tuple[str, str, str, str]:
        target = ""
        if self.handler == "httpGet":
            target = f"{self.port}{self.path or '/'}"
        elif self.handler in {"tcpSocket", "grpc"}:
            target = str(self.port)
        elif self.handler == "exec":
            target = " ".join(self.command)
        return (self.handler, str(self.port), target, self.path or "")


@dataclass(frozen=True)
class ContainerPort:
    name: str | None
    number: int
    protocol: str


@dataclass
class Container:
    name: str
    image: str | None
    ports: list[ContainerPort]
    probes: dict[str, Probe]
    has_prestop: bool
    line_path: Path

    def probe(self, kind: str) -> Probe | None:
        return self.probes.get(kind)

    @property
    def port_numbers(self) -> set[int]:
        return {port.number for port in self.ports}

    @property
    def port_names(self) -> set[str]:
        return {port.name for port in self.ports if port.name}


@dataclass
class Workload:
    kind: str
    name: str
    namespace: str
    replicas: int | None
    labels: dict[str, str]
    grace_period: int
    restart_policy: str
    long_running: bool
    containers: list[Container]
    source: str
    document_index: int
    line_path: Path


@dataclass
class Service:
    name: str
    namespace: str
    selector: dict[str, str]
    target_ports: list[int | str]
    source: str
    document_index: int
    line_path: Path


@dataclass
class Inventory:
    workloads: list[Workload] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    documents: int = 0
    skipped_objects: int = 0
    files: int = 0


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    remediation: str
    source: str
    line: int
    resource: str
    container: str | None
    probe: str | None
    evidence: str
    fingerprint: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "remediation": self.remediation,
            "source": self.source,
            "line": self.line,
            "resource": self.resource,
            "container": self.container,
            "probe": self.probe,
            "evidence": self.evidence,
            "fingerprint": self.fingerprint,
        }
