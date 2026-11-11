"""Orquestra a varredura: hash, base local e regras YARA-X."""

from collections import Counter
from dataclasses import asdict, dataclass, field

from . import __version__
from pathlib import Path

from .db import HashDB
from .hashing import sha256_file
from .yara_engine import YaraEngine
from .walker import DEFAULT_EXCLUDES, SkippedFile, iter_files


@dataclass
class FileResult:
    path: str
    size: int
    sha256: str
    findings: list[dict] = field(default_factory=list)


@dataclass
class ScanReport:
    root: str
    files: list[FileResult] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)

    @property
    def flagged(self) -> list[FileResult]:
        return [f for f in self.files if f.findings]

    def to_dict(self) -> dict:
        return {
            "tool": "hashscan",
            "version": __version__,
            "root": self.root,
            "summary": {
                "scanned": len(self.files),
                "skipped": len(self.skipped),
                "flagged": len(self.flagged),
                "by_severity": dict(Counter(
                    f.get("severity", "unknown") for r in self.flagged for f in r.findings)),
            },
            "files": [asdict(f) for f in self.files],
            "skipped": self.skipped,
        }


def scan(
    root: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    max_size: int | None = None,
    on_file=None,
    hash_db: HashDB | None = None,
    yara: YaraEngine | None = None,
) -> ScanReport:
    report = ScanReport(root=str(root))
    for item in iter_files(root, excludes, max_size):
        if isinstance(item, SkippedFile):
            report.skipped.append({"path": str(item.path), "reason": item.reason})
            continue
        try:
            result = FileResult(
                path=str(item),
                size=item.stat().st_size,
                sha256=sha256_file(item),
            )
        except OSError as e:
            report.skipped.append({"path": str(item), "reason": f"erro de leitura ({e.strerror})"})
            continue
        if hash_db is not None:
            source = hash_db.lookup(result.sha256)
            if source:
                result.findings.append({"type": "hash", "severity": "high",
                                        "detail": f"hash conhecido ({source})"})
        if yara is not None:
            try:
                result.findings.extend(yara.scan_file(item))
            except Exception as e:  # ScanError, TimeoutError: não derruba a varredura
                report.skipped.append({"path": str(item), "reason": f"YARA falhou ({e})"})
        report.files.append(result)
        if on_file:
            on_file(result)
    return report
