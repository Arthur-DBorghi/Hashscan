"""Orquestra a varredura: hash, base local e regras YARA-X."""

from collections import Counter
from dataclasses import asdict, dataclass, field

from . import __version__
from pathlib import Path

from .db import HashDB
from . import allowlist, heuristics
from .hashing import sha256_file
from .yara_engine import YaraEngine
from .walker import DEFAULT_EXCLUDES, SkippedFile, iter_files


@dataclass
class FileResult:
    path: str
    size: int
    sha256: str
    findings: list[dict] = field(default_factory=list)
    trusted: bool = False  # tinha alerta, mas está na lista de confiáveis


@dataclass
class ScanReport:
    root: str
    files: list[FileResult] = field(default_factory=list)
    skipped: list[dict] = field(default_factory=list)
    cancelled: bool = False

    @property
    def flagged(self) -> list[FileResult]:
        return [f for f in self.files if f.findings]

    def to_dict(self) -> dict:
        return {
            "tool": "hashscan",
            "version": __version__,
            "root": self.root,
            "cancelled": self.cancelled,
            "summary": {
                "scanned": len(self.files),
                "skipped": len(self.skipped),
                "flagged": len(self.flagged),
                "trusted": sum(1 for f in self.files if f.trusted),
                "by_severity": dict(Counter(
                    f.get("severity", "unknown") for r in self.flagged for f in r.findings)),
            },
            "files": [asdict(f) for f in self.files],
            "skipped": self.skipped,
        }


def analyze_file(
    item: Path,
    hash_db: HashDB | None = None,
    yara: YaraEngine | None = None,
    use_heuristics: bool = True,
) -> tuple[FileResult | None, list[dict]]:
    """Analisa um arquivo. Retorna o resultado (ou None) e os avisos de "ignorado"."""
    skipped: list[dict] = []
    try:
        result = FileResult(path=str(item), size=item.stat().st_size, sha256=sha256_file(item))
    except OSError as e:
        return None, [{"path": str(item), "reason": f"erro de leitura ({e.strerror})"}]
    if hash_db is not None:
        source = hash_db.lookup(result.sha256)
        if source:
            result.findings.append({"type": "hash", "severity": "high",
                                    "detail": f"hash conhecido ({source})"})
    if use_heuristics:
        try:
            result.findings.extend(heuristics.analyze(item, result.size))
        except OSError as e:
            skipped.append({"path": str(item), "reason": f"heurística falhou ({e.strerror})"})
    if yara is not None and yara.accepts(result.size):
        try:
            result.findings.extend(yara.scan_file(item))
        except Exception as e:  # ScanError, TimeoutError: não derruba a varredura
            skipped.append({"path": str(item), "reason": f"YARA falhou ({e})"})
    return result, skipped


def scan(
    root: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    max_size: int | None = None,
    on_file=None,
    hash_db: HashDB | None = None,
    yara: YaraEngine | None = None,
    use_heuristics: bool = True,
    trusted: set[str] | dict | None = None,
) -> ScanReport:
    """Varredura no próprio processo (usada pelo CLI quando --workers não é passado)."""
    report = ScanReport(root=str(root))
    for item in iter_files(root, excludes, max_size):
        if isinstance(item, SkippedFile):
            report.skipped.append({"path": str(item.path), "reason": item.reason})
            continue
        result, skipped = analyze_file(item, hash_db, yara, use_heuristics)
        report.skipped.extend(skipped)
        if result is None:
            continue
        if trusted:
            allowlist.apply(result, trusted)
        report.files.append(result)
        if on_file:
            on_file(result)
    return report
