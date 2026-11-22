"""Download e leitura das listas de hashes.

MalwareBazaar (abuse.ch) exige uma Auth-Key gratuita, criada em
https://auth.abuse.ch/. A chave vem de --auth-key ou da variável
ABUSECH_AUTH_KEY. Respeite os intervalos do abuse.ch: a lista "recent"
é gerada a cada 5 minutos e a completa, a cada hora.
"""

import io
import math
import os
import shutil
import tempfile
import time
import urllib.request
import zipfile
from collections.abc import Iterator
from pathlib import Path

from .credentials import load_key
from .db import extract_hashes

# Confira os endereços na página de exportação (logado) se mudarem.
MALWAREBAZAAR_URLS = {
    "recent": "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "full": "https://mb-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
}
USER_AGENT = "hashscan (projeto de estudo)"


def get_auth_key(cli_value: str | None) -> str | None:
    """Ordem: --auth-key, variável ABUSECH_AUTH_KEY, chave salva pelo agente."""
    return cli_value or os.environ.get("ABUSECH_AUTH_KEY") or load_key()


def read_hashes_file(path: Path) -> Iterator[str]:
    """Lê TXT, CSV ou ZIP (com TXT/CSV dentro) e devolve os SHA-256."""
    path = Path(path)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                if name.endswith("/"):
                    continue
                with zf.open(name) as raw:
                    text = io.TextIOWrapper(raw, encoding="utf-8", errors="replace")
                    yield from extract_hashes(text)
        return
    with path.open(encoding="utf-8", errors="replace") as f:
        yield from extract_hashes(f)


def download(url: str, dest: Path, timeout: int = 120) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out)


def fetch_malwarebazaar(kind: str, auth_key: str) -> Iterator[str]:
    url = MALWAREBAZAAR_URLS[kind].format(key=auth_key)
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / "export"
        download(url, dest)
        yield from read_hashes_file(dest)


# Intervalo mínimo entre downloads, como o abuse.ch pede: a lista "recent" é
# gerada a cada 5 minutos e a completa, a cada hora. Baixar antes disso só
# repete o mesmo arquivo e conta contra o uso justo da sua chave.
MIN_INTERVAL_S = {"recent": 5 * 60, "full": 60 * 60}


class TooSoon(Exception):
    def __init__(self, kind: str, wait_s: int):
        self.kind, self.wait_s = kind, wait_s
        label = "das últimas 48h" if kind == "recent" else "completa"
        espera = f"{wait_s} s" if wait_s < 60 else f"{math.ceil(wait_s / 60)} min"
        super().__init__(
            f"A lista {label} do MalwareBazaar foi baixada há pouco e o abuse.ch só gera uma nova "
            f"a cada {MIN_INTERVAL_S[kind] // 60} min. Tente de novo em {espera}.")


def update_from_malwarebazaar(db, kind: str, auth_key: str, now: float | None = None) -> int:
    """Baixa a lista e grava na base, respeitando o intervalo mínimo. Retorna quantos hashes novos.

    Só registra o horário depois de um download que deu certo: se falhar, pode tentar de novo.
    """
    now = time.time() if now is None else now
    key = f"fetched_{kind}"
    last = db.get_meta(key)
    if last is not None:
        elapsed = now - float(last)
        if 0 <= elapsed < MIN_INTERVAL_S[kind]:
            raise TooSoon(kind, math.ceil(MIN_INTERVAL_S[kind] - elapsed))
    new = db.add_many(fetch_malwarebazaar(kind, auth_key), "malwarebazaar")
    db.set_meta(key, str(now))
    if kind == "full":  # a lista completa inclui a recente
        db.set_meta("fetched_recent", str(now))
    return new
