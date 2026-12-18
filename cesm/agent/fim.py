"""File Integrity Monitoring (FIM) using SHA-256 hashing and Shannon entropy analysis."""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List

from ..models import FileIntegrityEvent


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0); > 7.4 often indicates encryption/packing."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def sha256_file(path: Path) -> tuple[str, int, float]:
    hasher = hashlib.sha256()
    sample = bytearray()
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            hasher.update(chunk)
            size += len(chunk)
            if len(sample) < 65536:
                remaining = 65536 - len(sample)
                sample.extend(chunk[:remaining])
    return hasher.hexdigest(), size, shannon_entropy(bytes(sample))


class FileIntegrityMonitor:
    """Maintains SHA-256 baselines over critical files/directories and emits tamper events."""

    def __init__(
        self,
        watch_paths: Iterable[Path],
        baseline_file: Path | None = None,
    ) -> None:
        self.watch_paths = [Path(p) for p in watch_paths]
        self.baseline_file = Path(baseline_file) if baseline_file else None
        self.baseline: Dict[str, Dict[str, object]] = {}
        if self.baseline_file and self.baseline_file.is_file():
            try:
                loaded = json.loads(self.baseline_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.baseline = loaded
            except (json.JSONDecodeError, OSError):
                self.baseline = {}

    def _iter_target_files(self) -> List[Path]:
        files: List[Path] = []
        for target in self.watch_paths:
            if target.is_file():
                files.append(target)
            elif target.is_dir():
                for child in sorted(target.rglob("*")):
                    if child.is_file():
                        files.append(child)
        return files

    def _save_baseline(self) -> None:
        if not self.baseline_file:
            return
        self.baseline_file.parent.mkdir(parents=True, exist_ok=True)
        self.baseline_file.write_text(json.dumps(self.baseline, indent=2), encoding="utf-8")

    def initialize_baseline(self) -> List[FileIntegrityEvent]:
        events: List[FileIntegrityEvent] = []
        new_baseline: Dict[str, Dict[str, object]] = {}
        for path in self._iter_target_files():
            try:
                digest, size, entropy = sha256_file(path)
            except OSError:
                continue
            key = str(path)
            new_baseline[key] = {"sha256": digest, "size_bytes": size}
            events.append(
                FileIntegrityEvent(
                    path=key,
                    event_type="BASELINE",
                    sha256=digest,
                    size_bytes=size,
                    entropy=entropy,
                )
            )
        self.baseline = new_baseline
        self._save_baseline()
        return events

    def scan_changes(self, update_baseline: bool = True) -> List[FileIntegrityEvent]:
        if not self.baseline:
            return self.initialize_baseline()

        current: Dict[str, tuple[str, int, float]] = {}
        for path in self._iter_target_files():
            try:
                current[str(path)] = sha256_file(path)
            except OSError:
                continue

        events: List[FileIntegrityEvent] = []
        for path_str, (digest, size, entropy) in current.items():
            prev = self.baseline.get(path_str)
            if prev is None:
                events.append(
                    FileIntegrityEvent(
                        path=path_str,
                        event_type="CREATED",
                        sha256=digest,
                        size_bytes=size,
                        entropy=entropy,
                    )
                )
            elif prev.get("sha256") != digest:
                events.append(
                    FileIntegrityEvent(
                        path=path_str,
                        event_type="MODIFIED",
                        sha256=digest,
                        previous_sha256=str(prev.get("sha256")),
                        size_bytes=size,
                        entropy=entropy,
                    )
                )

        for old_path, prev in self.baseline.items():
            if old_path not in current:
                events.append(
                    FileIntegrityEvent(
                        path=old_path,
                        event_type="DELETED",
                        previous_sha256=str(prev.get("sha256")),
                        size_bytes=int(prev.get("size_bytes") or 0),
                    )
                )

        if update_baseline and events:
            self.baseline = {
                path_str: {"sha256": digest, "size_bytes": size}
                for path_str, (digest, size, _) in current.items()
            }
            self._save_baseline()

        return events
