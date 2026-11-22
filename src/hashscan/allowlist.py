"""Lista de arquivos confiáveis (exceções).

O painel exporta um .json com os arquivos que você marcou como confiáveis;
o agente ou o CLI importam e passam a não alertar sobre eles.

Regra de segurança: a exceção vale por SHA-256 (o conteúdo exato) e só
silencia regras YARA e heurísticas. Um hash da lista de malware do
MalwareBazaar continua sendo alertado, mesmo que esteja na lista.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

from .paths import home_dir

FILE_NAME = "confiaveis.json"


def default_path() -> Path:
    return home_dir() / FILE_NAME


def _valid_sha(value: str) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value.lower())


def load(path: Path | None = None) -> dict[str, dict]:
    """sha256 -> entrada. Arquivo ausente ou inválido = lista vazia."""
    path = Path(path) if path else default_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {e["sha256"].lower(): e for e in data.get("entries", []) if _valid_sha(e.get("sha256"))}


def save(entries: dict[str, dict], path: Path | None = None) -> Path:
    path = Path(path) if path else default_path()
    data = {"tool": "hashscan", "type": "allowlist", "version": 1,
            "entries": sorted(entries.values(), key=lambda e: e.get("added_at", ""))}
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def import_file(source: Path, target: Path | None = None) -> tuple[int, int]:
    """Junta um .json exportado pelo painel à lista local. Retorna (novos, total)."""
    try:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError("o arquivo não é um JSON válido") from e
    if data.get("tool") != "hashscan" or data.get("type") != "allowlist":
        raise ValueError("o arquivo não é uma lista de confiáveis do hashscan")
    current = load(target)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    new = 0
    for e in data.get("entries", []):
        sha = str(e.get("sha256", "")).lower()
        if not _valid_sha(sha):
            continue
        if sha not in current:
            new += 1
        current[sha] = {"sha256": sha, "path": str(e.get("path", ""))[:500],
                        "rules": [str(r) for r in e.get("rules", [])][:20],
                        "added_at": e.get("added_at") or now}
    save(current, target)
    return new, len(current)


def remove(sha256: str, path: Path | None = None) -> bool:
    current = load(path)
    if current.pop(sha256.lower(), None) is None:
        return False
    save(current, path)
    return True


def apply(result, trusted: set[str] | dict) -> None:
    """Silencia YARA e heurísticas de um arquivo confiável. Hash conhecido nunca é silenciado."""
    if not result.findings or result.sha256.lower() not in trusted:
        return
    kept = [f for f in result.findings if f.get("type") == "hash"]
    if len(kept) != len(result.findings):
        result.trusted = True
    result.findings = kept
