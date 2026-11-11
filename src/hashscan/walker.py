"""Percorre uma pasta de forma recursiva, aplicando exclusões e limite de tamanho."""

import fnmatch
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

DEFAULT_EXCLUDES = (".git", "node_modules", "__pycache__", ".venv")

# Atributos do Windows de arquivo que não está no disco (OneDrive "só na nuvem",
# arquivo arquivado). Ler um desses força o download.
_FILE_ATTRIBUTE_OFFLINE = 0x00001000
_FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
_NOT_LOCAL = (_FILE_ATTRIBUTE_OFFLINE | _FILE_ATTRIBUTE_RECALL_ON_OPEN
              | _FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
_isjunction = getattr(os.path, "isjunction", lambda _p: False)  # Python 3.12+


def is_cloud_only(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _NOT_LOCAL)


@dataclass(frozen=True)
class SkippedFile:
    path: Path
    reason: str


def _excluded(name: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(name, p) for p in patterns)


def iter_files(
    root: Path,
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    max_size: int | None = None,
) -> Iterator[Path | SkippedFile]:
    """Gera os arquivos a escanear (Path) ou os ignorados (SkippedFile).

    Não segue links simbólicos nem junções do Windows (evita loops) e não lê
    arquivos que estão só na nuvem (evita baixar o OneDrive inteiro).
    """
    root = Path(root)
    if root.is_file():
        yield root
        return

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not _excluded(d, excludes)
                             and not _isjunction(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if _excluded(name, excludes):
                continue
            if path.is_symlink():
                yield SkippedFile(path, "link simbólico")
                continue
            try:
                st = path.stat()
            except OSError as e:
                yield SkippedFile(path, f"sem acesso ({e.strerror})")
                continue
            if is_cloud_only(st):
                yield SkippedFile(path, "só na nuvem (não baixado)")
                continue
            size = st.st_size
            if max_size is not None and size > max_size:
                yield SkippedFile(path, f"maior que o limite ({size} bytes)")
                continue
            yield path
