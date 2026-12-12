"""Inventory extraction from parsed Kubernetes manifests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from typing import Any

from .loader import Document
from .model import Container, ContainerPort, Inventory, Path, Probe, Service, Workload

LONG_RUNNING_KINDS = frozenset(
    {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Pod"}
)
TEMPLATE_KINDS = frozenset(
    {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"}
)
PROBE_KINDS = ("livenessProbe", "readinessProbe", "startupProbe")


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_str(value: Any, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _as_int(value: Any, default: int) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return default
    return default


def _port_value(value: Any) -> int | str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _labels(metadata: dict[str, Any]) -> dict[str, str]:
    raw = _as_dict(metadata.get("labels"))
    return {str(key): str(value) for key, value in raw.items() if isinstance(value, str)}


def _pod_spec(doc: dict[str, Any], kind: str) -> tuple[dict[str, Any], Path, dict[str, Any]] | None:
    spec = _as_dict(doc.get("spec"))
    metadata = _as_dict(doc.get("metadata"))
    if kind == "Pod":
        return spec, ("spec",), metadata
    if kind == "CronJob":
        job_spec = _as_dict(_as_dict(spec.get("jobTemplate")).get("spec"))
        template = _as_dict(job_spec.get("template"))
        return (
            _as_dict(template.get("spec")),
            ("spec", "jobTemplate", "spec", "template", "spec"),
            _as_dict(template.get("metadata")),
        )
    if kind in TEMPLATE_KINDS:
        template = _as_dict(spec.get("template"))
        return (
            _as_dict(template.get("spec")),
            ("spec", "template", "spec"),
            _as_dict(template.get("metadata")),
        )
    return None


def _parse_probe(kind: str, raw: dict[str, Any], path: Path) -> Probe:
    handler = "unknown"
    port: int | str | None = None
    request_path: str | None = None
    command: tuple[str, ...] = ()
    for candidate in ("httpGet", "tcpSocket", "grpc", "exec"):
        if candidate in raw:
            handler = candidate
            break
    if handler == "httpGet":
        http = _as_dict(raw.get("httpGet"))
        port = _port_value(http.get("port"))
        request_path = _as_str(http.get("path"), "/")
    elif handler in {"tcpSocket", "grpc"}:
        target = _as_dict(raw.get(handler))
        port = _port_value(target.get("port"))
    elif handler == "exec":
        exec_block = _as_dict(raw.get("exec"))
        command = tuple(str(item) for item in _as_list(exec_block.get("command")))
    return Probe(
        kind=kind,
        handler=handler,
        port=port,
        path=request_path,
        command=command,
        initial_delay=_as_int(raw.get("initialDelaySeconds"), 0),
        period=_as_int(raw.get("periodSeconds"), 10),
        timeout=_as_int(raw.get("timeoutSeconds"), 1),
        success_threshold=_as_int(raw.get("successThreshold"), 1),
        failure_threshold=_as_int(raw.get("failureThreshold"), 3),
        line_path=path,
    )


def _parse_container(raw: dict[str, Any], path: Path) -> Container:
    ports: list[ContainerPort] = []
    for port_raw in _as_list(raw.get("ports")):
        port = _as_dict(port_raw)
        number = _as_int(port.get("containerPort"), 0)
        if number < 1:
            continue
        name = _as_str(port.get("name"), "") or None
        protocol = _as_str(port.get("protocol"), "TCP").upper()
        ports.append(ContainerPort(name=name, number=number, protocol=protocol))
    probes: dict[str, Probe] = {}
    for probe_kind in PROBE_KINDS:
        probe_raw = raw.get(probe_kind)
        if isinstance(probe_raw, dict):
            probes[probe_kind] = _parse_probe(probe_kind, probe_raw, (*path, probe_kind))
    lifecycle = _as_dict(raw.get("lifecycle"))
    return Container(
        name=_as_str(raw.get("name"), "unnamed"),
        image=_as_str(raw.get("image"), "") or None,
        ports=ports,
        probes=probes,
        has_prestop=lifecycle.get("preStop") is not None,
        line_path=path,
    )


def _workload_from_document(
    doc: dict[str, Any], document: Document, source: str
) -> Workload | None:
    kind = _as_str(doc.get("kind"))
    if kind not in LONG_RUNNING_KINDS and kind not in {"Job", "CronJob"}:
        return None
    metadata = _as_dict(doc.get("metadata"))
    name = _as_str(metadata.get("name"), "unnamed")
    namespace = _as_str(metadata.get("namespace"), "default")
    located = _pod_spec(doc, kind)
    if located is None:
        return None
    pod_spec, pod_path, template_metadata = located
    containers_raw = _as_list(pod_spec.get("containers"))
    if not containers_raw:
        return None
    containers = [
        _parse_container(_as_dict(raw), (*pod_path, "containers", index))
        for index, raw in enumerate(containers_raw)
    ]
    spec = _as_dict(doc.get("spec"))
    replicas = None
    if kind in {"Deployment", "StatefulSet", "ReplicaSet", "ReplicationController"}:
        replicas = _as_int(spec.get("replicas"), 1)
    elif kind == "Pod":
        replicas = 1
    return Workload(
        kind=kind,
        name=name,
        namespace=namespace,
        replicas=replicas,
        labels=_labels(template_metadata),
        grace_period=_as_int(pod_spec.get("terminationGracePeriodSeconds"), 30),
        restart_policy=_as_str(pod_spec.get("restartPolicy"), "Always"),
        long_running=kind in LONG_RUNNING_KINDS,
        containers=containers,
        source=source,
        document_index=document.index,
        line_path=(*pod_path, "containers"),
    )


def _service_from_document(doc: dict[str, Any], document: Document) -> Service | None:
    if _as_str(doc.get("kind")) != "Service":
        return None
    metadata = _as_dict(doc.get("metadata"))
    spec = _as_dict(doc.get("spec"))
    selector = {
        str(key): str(value)
        for key, value in _as_dict(spec.get("selector")).items()
        if isinstance(value, str)
    }
    target_ports: list[int | str] = []
    for port_raw in _as_list(spec.get("ports")):
        port = _as_dict(port_raw)
        target = _port_value(port.get("targetPort"))
        if target is None:
            target = _port_value(port.get("port"))
        if target is not None:
            target_ports.append(target)
    return Service(
        name=_as_str(metadata.get("name"), "unnamed"),
        namespace=_as_str(metadata.get("namespace"), "default"),
        selector=selector,
        target_ports=target_ports,
        source=document.source,
        document_index=document.index,
        line_path=("spec", "selector"),
    )


def build_inventory(documents: list[Document], files: int) -> Inventory:
    """Build a deterministic inventory from parsed documents."""
    inventory = Inventory(files=files)
    for document in documents:
        if not isinstance(document.data, dict):
            inventory.skipped_objects += 1
            continue
        inventory.documents += 1
        workload = _workload_from_document(document.data, document, document.source)
        if workload is not None:
            inventory.workloads.append(workload)
            continue
        service = _service_from_document(document.data, document)
        if service is not None:
            inventory.services.append(service)
            continue
        inventory.skipped_objects += 1
    inventory.workloads.sort(key=lambda item: (item.source, item.namespace, item.kind, item.name))
    inventory.services.sort(key=lambda item: (item.source, item.namespace, item.name))
    return inventory
