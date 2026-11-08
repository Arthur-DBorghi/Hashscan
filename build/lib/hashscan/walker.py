"""Percorre uma pasta de forma recursiva, aplicando exclusões e limite de tamanho."""

import fnmatch
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

DEFAULT_EXCLUDES = (".git", "node_modules", "__pycache__", ".venv")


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

    Não segue links simbólicos, para não sair da pasta nem entrar em loop.
    """
    root = Path(root)
    if root.is_file():
        yield root
        return

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not _excluded(d, excludes))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if _excluded(name, excludes):
                continue
            if path.is_symlink():
                yield SkippedFile(path, "link simbólico")
                continue
            try:
                size = path.stat().st_size
            except OSError as e:
                yield SkippedFile(path, f"sem acesso ({e.strerror})")
                continue
            if max_size is not None and size > max_size:
                yield SkippedFile(path, f"maior que o limite ({size} bytes)")
                continue
            yield path
