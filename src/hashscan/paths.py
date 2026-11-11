"""Pasta de dados do hashscan (base, chave, relatórios, configuração)."""

import os
from pathlib import Path


def home_dir() -> Path:
    """HASHSCAN_HOME, se definido; senão ~/.hashscan (C:\\Users\\<você>\\.hashscan no Windows)."""
    env = os.environ.get("HASHSCAN_HOME")
    path = Path(env) if env else Path.home() / ".hashscan"
    path.mkdir(parents=True, exist_ok=True)
    return path
