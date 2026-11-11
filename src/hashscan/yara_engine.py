"""Integração com o YARA-X: carrega as regras e escaneia arquivos."""

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yara_x

RULE_SUFFIXES = (".yar", ".yara")
SCAN_TIMEOUT_S = 10
# Todas as regras embutidas só valem para arquivos pequenos (a maior exige < 5 MB).
# Passar o YARA num ISO de 6 GB só gasta tempo e estoura o limite de 10 s; acima
# disso, o arquivo é verificado só pelo hash.
DEFAULT_MAX_SIZE = 16 * 1024 * 1024


class RulesError(Exception):
    """Erro ao carregar ou compilar regras."""


@dataclass(frozen=True)
class RuleInfo:
    namespace: str
    identifier: str
    description: str
    severity: str


def builtin_rules_dir() -> Path:
    return Path(str(resources.files("hashscan") / "rules"))


def _rule_files(rules_dir: Path) -> list[Path]:
    if not rules_dir.is_dir():
        raise RulesError(f"pasta de regras não existe: {rules_dir}")
    files = sorted(p for p in rules_dir.rglob("*") if p.suffix.lower() in RULE_SUFFIXES)
    if not files:
        raise RulesError(f"nenhuma regra (.yar/.yara) em {rules_dir}")
    return files


def _meta(metadata) -> dict:
    return dict(metadata)


class YaraEngine:
    """Compila todas as regras de uma pasta. Cada arquivo vira um namespace."""

    def __init__(self, rules_dir: Path | None = None, max_size: int | None = DEFAULT_MAX_SIZE):
        self.max_size = max_size  # None = sem limite
        self.rules_dir = Path(rules_dir) if rules_dir else builtin_rules_dir()
        compiler = yara_x.Compiler()
        for path in _rule_files(self.rules_dir):
            compiler.new_namespace(path.stem)
            try:
                compiler.add_source(path.read_text(encoding="utf-8"), origin=str(path))
            except yara_x.CompileError as e:
                raise RulesError(f"erro na regra {path.name}:\n{e}") from e
        self.rules = compiler.build()
        self.scanner = yara_x.Scanner(self.rules)
        self.scanner.set_timeout(SCAN_TIMEOUT_S)

    def list_rules(self) -> list[RuleInfo]:
        out = []
        for r in self.rules:
            meta = _meta(r.metadata)
            out.append(RuleInfo(r.namespace, r.identifier,
                                str(meta.get("description", "")),
                                str(meta.get("severity", "unknown"))))
        return out

    def accepts(self, size: int) -> bool:
        return self.max_size is None or size <= self.max_size

    def scan_file(self, path: Path) -> list[dict]:
        """Retorna um finding por regra que bateu. Levanta yara_x.ScanError/TimeoutError."""
        results = self.scanner.scan_file(str(path))
        findings = []
        for rule in results.matching_rules:
            meta = _meta(rule.metadata)
            findings.append({
                "type": "yara",
                "rule": f"{rule.namespace}.{rule.identifier}",
                "severity": str(meta.get("severity", "unknown")),
                "detail": f"regra YARA {rule.identifier}: {meta.get('description', '')}".strip(": "),
            })
        return findings
