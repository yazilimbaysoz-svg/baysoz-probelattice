"""End-to-end and unit tests for Baysoz Probelattice.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import io
import json
import shutil
import sys
from pathlib import Path

import pytest

from baysoz_probelattice import ATTRIBUTION, __version__
from baysoz_probelattice.cli import main
from baysoz_probelattice.extract import build_inventory
from baysoz_probelattice.loader import parse_documents
from baysoz_probelattice.rules import RULES, evaluate

FIXTURES = Path(__file__).parent / "fixtures"

# fixture -> exact set of rule IDs it must trigger
EXPECTED_RULES: dict[str, set[str]] = {
    "restart_loop.yaml": {"PL004", "PL007", "PL010"},
    "service_no_readiness.yaml": {"PL001", "PL002"},
    "named_port_broken.yaml": {"PL004", "PL005", "PL012"},
    "termination_race.yaml": {"PL009"},
    "cascade.yaml": {"PL014"},
    "identical_probes.yaml": {"PL011"},
    "exec_network.yaml": {"PL013"},
    "unknown_handler.yaml": {"PL015"},
    "aggressive.yaml": {"PL016"},
    "invalid_port.yaml": {"PL017"},
    "startup_success.yaml": {"PL005"},
    "valid_clean.yaml": set(),
    "multi_document.yaml": set(),
    "full_spectrum.yaml": {f"PL{index:03d}" for index in range(1, 18)},
}


def _run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.parametrize("fixture,expected", sorted(EXPECTED_RULES.items()))
def test_fixture_triggers_exact_rules(
    capsys: pytest.CaptureFixture[str], fixture: str, expected: set[str]
) -> None:
    code, out, _ = _run(
        capsys, str(FIXTURES / fixture), "--format", "json", "--fail-on", "none"
    )
    payload = json.loads(out)
    found = {finding["ruleId"] for finding in payload["findings"]}
    assert found == expected
    assert code == 0


def test_version_attributes_baysoz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert __version__ in out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out


def test_help_attributes_baysoz_labs(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "Baysöz Labs" in out
    assert "baysozlabs@proton.me" in out
    assert "--format" in out
    assert "--fail-on" in out


def test_list_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "--list-rules")
    assert code == 0
    for rule_id in RULES:
        assert rule_id in out
    assert ATTRIBUTION in out


def test_clean_manifest_passes_and_is_green(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, str(FIXTURES / "valid_clean.yaml"), "--no-color")
    assert code == 0
    assert "PASS" in out
    assert "no probe-lifecycle findings" in out
    assert "Baysöz Labs" in out


def test_high_severity_fails_by_default(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, str(FIXTURES / "restart_loop.yaml"), "--no-color")
    assert code == 1
    assert "FAIL" in out
    assert "PL007" in out


def test_fail_on_thresholds(capsys: pytest.CaptureFixture[str]) -> None:
    base = ("--no-color",)
    code_low, _, _ = _run(capsys, str(FIXTURES / "aggressive.yaml"), *base)
    assert code_low == 0
    code_low_gate, _, _ = _run(
        capsys, str(FIXTURES / "aggressive.yaml"), "--fail-on", "low", *base
    )
    assert code_low_gate == 1
    code_none, _, _ = _run(
        capsys, str(FIXTURES / "restart_loop.yaml"), "--fail-on", "none", *base
    )
    assert code_none == 0


def test_json_report_shape(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, str(FIXTURES / "restart_loop.yaml"), "--format", "json")
    assert code == 1
    payload = json.loads(out)
    assert payload["schemaVersion"] == "1.0"
    assert payload["tool"]["vendor"] == "Baysöz Labs"
    assert payload["tool"]["email"] == "baysozlabs@proton.me"
    assert payload["summary"]["findings"] == len(payload["findings"])
    assert payload["summary"]["bySeverity"]["high"] >= 1
    for finding in payload["findings"]:
        assert finding["line"] >= 1
        assert len(finding["fingerprint"]) == 16
        assert finding["ruleId"] in RULES


def test_sarif_report_is_valid_and_indexed(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, str(FIXTURES / "restart_loop.yaml"), "--format", "sarif")
    assert code == 1
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["organization"] == "Baysöz Labs"
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == sorted(RULES)
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["results"]
    for result in run["results"]:
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]
        assert result["level"] in {"error", "warning", "note"}
        region = result["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1
        assert result["partialFingerprints"]["probelattice/v1"]


def test_output_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    destination = tmp_path / "report.sarif"
    code, out, _ = _run(
        capsys,
        str(FIXTURES / "termination_race.yaml"),
        "--format",
        "sarif",
        "-o",
        str(destination),
    )
    assert code == 1
    assert out == ""
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"


def test_ignore_suppresses_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(
        capsys,
        str(FIXTURES / "restart_loop.yaml"),
        "--ignore",
        "PL004,PL007",
        "--ignore",
        "PL010",
        "--no-color",
    )
    assert code == 0
    assert "PASS" in out


def test_unknown_ignore_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(capsys, str(FIXTURES / "valid_clean.yaml"), "--ignore", "PL999")
    assert code == 2
    assert "unknown rule id" in err


def test_stdin_manifest(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = """
apiVersion: v1
kind: Pod
metadata:
  name: stdin-pod
spec:
  containers:
    - name: app
      image: example/app:1.0
      ports:
        - name: http
          containerPort: 8080
      livenessProbe:
        httpGet:
          path: /livez
          port: http
        periodSeconds: 5
        timeoutSeconds: 5
        failureThreshold: 3
"""
    monkeypatch.setattr(sys, "stdin", io.StringIO(manifest))
    code, out, _ = _run(capsys, "-", "--format", "json")
    assert code == 1
    payload = json.loads(out)
    assert {finding["ruleId"] for finding in payload["findings"]} == {"PL004"}


def test_invalid_yaml_is_reported(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(capsys, str(FIXTURES / "invalid_yaml.yaml"))
    assert code == 2
    assert "invalid YAML" in err


def test_missing_path_is_reported(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = _run(capsys, str(FIXTURES / "does-not-exist.yaml"))
    assert code == 2
    assert "no such file" in err


def test_missing_targets_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert "at least one PATH" in err


def test_directory_scan_deduplicates(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    for name in ("restart_loop.yaml", "termination_race.yaml"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    code, out, _ = _run(capsys, str(tmp_path), "--format", "json")
    assert code == 1
    payload = json.loads(out)
    assert payload["summary"]["files"] == 2
    assert payload["summary"]["workloads"] == 2


def test_line_numbers_follow_source_order() -> None:
    text = (FIXTURES / "restart_loop.yaml").read_text(encoding="utf-8")
    documents = parse_documents(text, "restart_loop.yaml")
    assert len(documents) == 1
    lines = documents[0].lines
    liveness = lines[("spec", "template", "spec", "containers", 0, "livenessProbe")]
    readiness = lines[("spec", "template", "spec", "containers", 0, "readinessProbe")]
    assert 1 < liveness < readiness


def test_multidocument_inventory_counts() -> None:
    text = (FIXTURES / "multi_document.yaml").read_text(encoding="utf-8")
    documents = parse_documents(text, "multi_document.yaml")
    inventory = build_inventory(documents, files=1)
    assert inventory.documents == 3
    assert inventory.skipped_objects == 1
    assert len(inventory.workloads) == 1
    assert len(inventory.services) == 1


def test_reports_are_deterministic() -> None:
    text = (FIXTURES / "restart_loop.yaml").read_text(encoding="utf-8")
    documents = parse_documents(text, "restart_loop.yaml")
    inventory = build_inventory(documents, files=1)
    first = evaluate(inventory, documents)
    second = evaluate(inventory, documents)
    assert [item.fingerprint for item in first] == [item.fingerprint for item in second]
    assert [item.as_dict() for item in first] == [item.as_dict() for item in second]


def test_no_network_or_subprocess_usage() -> None:
    source_root = Path(__file__).parents[1] / "src" / "baysoz_probelattice"
    forbidden = ("import socket", "import subprocess", "urllib.request", "http.client")
    for path in source_root.glob("*.py"):
        content = path.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in content, f"{needle} found in {path.name}"
