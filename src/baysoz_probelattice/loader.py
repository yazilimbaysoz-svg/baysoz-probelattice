"""Deterministic YAML loading with line-number tracking.

The loader walks PyYAML's composed node graph so that every mapping key and
sequence element carries its 1-based source line. This keeps SARIF locations
accurate without mutating user data. Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path as FsPath
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from .errors import ManifestError
from .model import Path

_MERGE_TAG = "tag:yaml.org,2002:merge"
_NULL_TAG = "tag:yaml.org,2002:null"
_BOOL_TAG = "tag:yaml.org,2002:bool"
_INT_TAG = "tag:yaml.org,2002:int"
_FLOAT_TAG = "tag:yaml.org,2002:float"
_TRUE_VALUES = frozenset({"true", "yes", "on", "y", "1"})


@dataclass(frozen=True)
class Document:
    """A single parsed YAML document plus its line map."""

    data: Any
    lines: dict[Path, int]
    source: str
    index: int

    def line_for(self, path: Path) -> int:
        """Return the best known 1-based line for a structural path."""
        candidate = tuple(path)
        while candidate:
            if candidate in self.lines:
                return self.lines[candidate]
            candidate = candidate[:-1]
        return self.lines.get((), 1)


def _scalar(node: ScalarNode) -> Any:
    tag = node.tag
    value = node.value
    if tag == _NULL_TAG:
        return None
    if tag == _BOOL_TAG:
        return value.strip().lower() in _TRUE_VALUES
    if tag == _INT_TAG:
        try:
            return int(value, 0)
        except ValueError:
            return value
    if tag == _FLOAT_TAG:
        try:
            return float(value)
        except ValueError:
            return value
    return value


def _convert(node: Node, path: Path, lines: dict[Path, int]) -> Any:
    lines[path] = node.start_mark.line + 1
    if isinstance(node, MappingNode):
        result: dict[Any, Any] = {}
        merges: list[Any] = []
        for key_node, value_node in node.value:
            if key_node.tag == _MERGE_TAG:
                merged = _convert(value_node, path, lines)
                if isinstance(merged, list):
                    merges.extend(item for item in merged if isinstance(item, dict))
                elif isinstance(merged, dict):
                    merges.append(merged)
                continue
            key = _scalar(key_node) if isinstance(key_node, ScalarNode) else str(key_node)
            result[key] = _convert(value_node, (*path, str(key)), lines)
        for merged in merges:
            for key, value in merged.items():
                result.setdefault(key, value)
        return result
    if isinstance(node, SequenceNode):
        output: list[Any] = []
        for index, item in enumerate(node.value):
            output.append(_convert(item, (*path, index), lines))
        return output
    if isinstance(node, ScalarNode):
        return _scalar(node)
    return None


def parse_documents(text: str, source: str) -> list[Document]:
    """Parse every YAML document in *text*, preserving line information."""
    try:
        nodes = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as exc:
        raise ManifestError(source, f"invalid YAML: {exc}") from exc
    documents: list[Document] = []
    for index, node in enumerate(nodes):
        if node is None:
            continue
        lines: dict[Path, int] = {}
        data = _convert(node, (), lines)
        documents.append(Document(data=data, lines=lines, source=source, index=index))
    return documents


def read_file(path: FsPath) -> str:
    """Read a UTF-8 manifest, raising a ManifestError on failure."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(str(path), f"cannot read file: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise ManifestError(str(path), "file is not valid UTF-8") from exc


def looks_like_manifest(path: FsPath) -> bool:
    return path.suffix.lower() in {".yaml", ".yml"}


def collect_files(targets: list[str], base: FsPath) -> list[FsPath]:
    """Expand files and directories into a sorted, de-duplicated file list."""
    collected: dict[str, FsPath] = {}
    for target in targets:
        candidate = FsPath(target)
        if candidate.is_dir():
            for child in sorted(candidate.rglob("*")):
                if child.is_file() and looks_like_manifest(child):
                    ignored_dirs = {".git", "node_modules", "vendor", ".venv"}
                    if any(part in ignored_dirs for part in child.parts):
                        continue
                    collected[str(child.resolve())] = child
        elif candidate.is_file():
            collected[str(candidate.resolve())] = candidate
        else:
            raise ManifestError(target, "no such file or directory")
    try:
        base_resolved = base.resolve()
    except OSError:
        base_resolved = base
    return sorted(collected.values(), key=lambda item: _relative(item, base_resolved))


def _relative(path: FsPath, base: FsPath) -> str:
    try:
        return path.resolve().relative_to(base).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


def display_path(path: FsPath, base: FsPath) -> str:
    return _relative(path, base)
