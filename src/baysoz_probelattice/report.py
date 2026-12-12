"""Deterministic text, JSON and SARIF 2.1.0 renderers.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from typing import Any

from . import ATTRIBUTION, HOMEPAGE, __version__
from .model import Finding, Inventory, Severity
from .rules import RULES

_SARIF_LEVEL = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
_SEVERITY_LABEL = {
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED",
    Severity.LOW: "LOW",
}


def count_by_severity(findings: list[Finding]) -> dict[str, int]:
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def _summary(findings: list[Finding], inventory: Inventory) -> dict[str, Any]:
    counts = count_by_severity(findings)
    return {
        "files": inventory.files,
        "documents": inventory.documents,
        "workloads": len(inventory.workloads),
        "services": len(inventory.services),
        "skippedObjects": inventory.skipped_objects,
        "findings": len(findings),
        "bySeverity": counts,
    }


def _color(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def render_text(findings: list[Finding], inventory: Inventory, color: bool = False) -> str:
    summary = _summary(findings, inventory)
    lines: list[str] = []
    lines.append(
        _color(
            f"probelattice {__version__} - Kubernetes probe lifecycle safety oracle",
            "1",
            color,
        )
    )
    lines.append("Baysöz Labs <baysozlabs@proton.me>")
    lines.append("")
    lines.append(
        "Scanned {files} file(s), {documents} document(s), {workloads} workload(s), "
        "{services} service(s)".format(**summary)
    )
    if inventory.skipped_objects:
        lines.append(f"Ignored {inventory.skipped_objects} non-workload object(s)")
    lines.append("")

    current_source = None
    severity_codes = {
        Severity.HIGH: "31;1",
        Severity.MEDIUM: "33;1",
        Severity.LOW: "36",
    }
    for finding in findings:
        if finding.source != current_source:
            current_source = finding.source
            lines.append(_color(current_source, "1", color))
        label = _SEVERITY_LABEL[finding.severity]
        label = _color(f"{label:<4}", severity_codes[finding.severity], color)
        subject = finding.resource
        details = [f"container={finding.container}"] if finding.container else []
        if finding.probe:
            details.append(f"probe={finding.probe}")
        suffix = f" [{' '.join(details)}]" if details else ""
        lines.append(
            f"  {label} {finding.rule_id}  {subject}{suffix}  line {finding.line}"
        )
        lines.append(f"        {finding.evidence}")
        lines.append(f"        fix: {finding.remediation}")

    lines.append("")
    counts = summary["bySeverity"]
    total = summary["findings"]
    if total:
        verdict = _color("FAIL", "31;1", color)
        lines.append(
            f"{verdict} {total} finding(s): {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low"
        )
    else:
        verdict = _color("PASS", "32;1", color)
        lines.append(f"{verdict} no probe-lifecycle findings")
    return "\n".join(lines)


def render_json(findings: list[Finding], inventory: Inventory) -> str:
    payload = {
        "schemaVersion": "1.0",
        "tool": {
            "name": "probelattice",
            "version": __version__,
            "vendor": "Baysöz Labs",
            "email": "baysozlabs@proton.me",
            "homepage": HOMEPAGE,
        },
        "summary": _summary(findings, inventory),
        "findings": [finding.as_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False)


def render_sarif(findings: list[Finding], inventory: Inventory) -> str:
    rule_ids = sorted(RULES)
    rule_index = {rule_id: index for index, rule_id in enumerate(rule_ids)}
    rules = []
    for rule_id in rule_ids:
        meta = RULES[rule_id]
        rules.append(
            {
                "id": meta.rule_id,
                "name": meta.name,
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "help": {
                    "text": meta.remediation,
                    "markdown": f"**Remediation:** {meta.remediation}",
                },
                "helpUri": f"{HOMEPAGE}/blob/main/docs/ARCHITECTURE.md#{meta.rule_id.lower()}",
                "defaultConfiguration": {"level": _SARIF_LEVEL[meta.severity]},
                "properties": {
                    "tags": list(meta.tags),
                    "severity": meta.severity.value,
                    "vendor": "Baysöz Labs",
                },
            }
        )
    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index[finding.rule_id],
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}: {finding.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.source},
                            "region": {"startLine": finding.line},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": finding.resource,
                                "kind": "resource",
                            }
                        ],
                    }
                ],
                "partialFingerprints": {"probelattice/v1": finding.fingerprint},
                "properties": {
                    "severity": finding.severity.value,
                    "resource": finding.resource,
                    "container": finding.container,
                    "probe": finding.probe,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                    "vendor": "Baysöz Labs",
                },
            }
        )
    summary = _summary(findings, inventory)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "probelattice",
                        "fullName": (
                            "Baysoz Probelattice - Kubernetes probe lifecycle safety oracle"
                        ),
                        "informationUri": HOMEPAGE,
                        "version": __version__,
                        "semanticVersion": __version__,
                        "organization": "Baysöz Labs",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [],
                        "properties": {"vendor": "Baysöz Labs", "email": "baysozlabs@proton.me"},
                    }
                ],
                "properties": {
                    "vendor": "Baysöz Labs",
                    "email": "baysozlabs@proton.me",
                    "summary": summary,
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render(findings: list[Finding], inventory: Inventory, fmt: str, color: bool = False) -> str:
    if fmt == "text":
        return render_text(findings, inventory, color=color)
    if fmt == "json":
        return render_json(findings, inventory)
    if fmt == "sarif":
        return render_sarif(findings, inventory)
    raise ValueError(f"unsupported output format: {fmt}")


__all__ = ["ATTRIBUTION", "count_by_severity", "render"]
