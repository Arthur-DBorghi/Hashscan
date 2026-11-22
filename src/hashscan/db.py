"""Base local de hashes conhecidos (SQLite)."""

import os
import re
import sqlite3
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from .paths import home_dir

SHA256_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
BATCH = 10_000


def default_db_path() -> Path:
    """HASHSCAN_DB, se definido; senão <pasta do hashscan>/hashes.db."""
    env = os.environ.get("HASHSCAN_DB")
    return Path(env) if env else home_dir() / "hashes.db"


def extract_hashes(lines: Iterable[str]) -> Iterator[str]:
    """Pega o primeiro SHA-256 de cada linha. Ignora comentários (#) e cabeçalhos.

    Serve tanto para TXT (um hash por linha) quanto para CSV, em que o
    SHA-256 é uma das colunas.
    """
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = SHA256_RE.search(line)
        if m:
            yield m.group(0).lower()


class HashDB:
    def __init__(self, path: Path, readonly: bool = False):
        self.path = Path(path)
        if readonly:
            # Vários processos lendo ao mesmo tempo, sem travar a base.
            self.conn = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS hashes (
                sha256   TEXT PRIMARY KEY,
                source   TEXT NOT NULL,
                added_at TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
            """
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.conn.close()

    def add_many(self, hashes: Iterable[str], source: str) -> int:
        """Insere hashes (ignora repetidos). Retorna quantos eram novos."""
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        before = self.count()
        batch: list[tuple[str, str, str]] = []
        with self.conn:
            for h in hashes:
                batch.append((h.lower(), source, now))
                if len(batch) >= BATCH:
                    self.conn.executemany("INSERT OR IGNORE INTO hashes VALUES (?,?,?)", batch)
                    batch.clear()
            if batch:
                self.conn.executemany("INSERT OR IGNORE INTO hashes VALUES (?,?,?)", batch)
            self.conn.execute(
                "INSERT OR REPLACE INTO meta VALUES ('updated_at', ?)", (now,)
            )
        return self.count() - before

    def lookup(self, sha256: str) -> str | None:
        """Retorna a origem do hash, ou None se não for conhecido."""
        row = self.conn.execute(
            "SELECT source FROM hashes WHERE sha256 = ?", (sha256.lower(),)
        ).fetchone()
        return row[0] if row else None

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM hashes").fetchone()[0]

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def updated_at(self) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key='updated_at'").fetchone()
        return row[0] if row else None
