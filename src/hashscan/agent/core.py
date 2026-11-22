"""Lógica do agente, separada da janela para poder ser testada."""

import base64
import gzip
import json
import socket
import time
import webbrowser
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .. import __version__
from .. import allowlist
from ..db import HashDB, default_db_path
from ..feeds import update_from_malwarebazaar
from ..paths import home_dir
from ..parallel import mode_settings, scan_parallel
from ..scanner import ScanReport

PANEL_URL = "https://hashscan-painel.arthur-defborghi.workers.dev/"
MAX_FLAGGED = 300           # quantos arquivos suspeitos vão para o painel
MAX_SKIPPED_SAMPLE = 100    # quantos ignorados (com caminho) vão para o painel
MAX_FRAGMENT = 1_500_000    # tamanho máximo do endereço (navegadores aguentam ~2 MB)


# --- configuração ------------------------------------------------------------
def config_path() -> Path:
    return home_dir() / "agente.json"


def load_config() -> dict:
    cfg = {"panel_url": PANEL_URL, "last_folder": str(Path.home() / "Downloads"),
           "open_panel": True, "mask_paths": True, "mode": "suave"}
    try:
        cfg.update(json.loads(config_path().read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    return cfg


def save_config(cfg: dict) -> None:
    config_path().write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def reports_dir() -> Path:
    path = home_dir() / "relatorios"
    path.mkdir(exist_ok=True)
    return path


# --- base de hashes -----------------------------------------------------------
def db_status() -> tuple[int, str | None]:
    path = default_db_path()
    if not path.exists():
        return 0, None
    with HashDB(path) as db:
        return db.count(), db.updated_at()


def update_db(auth_key: str, source: str = "recent") -> tuple[int, int]:
    """Levanta feeds.TooSoon se a lista foi baixada há pouco (intervalo do abuse.ch)."""
    with HashDB(default_db_path()) as db:
        new = update_from_malwarebazaar(db, source, auth_key)
        return new, db.count()


# --- scan --------------------------------------------------------------------
def run_scan(folder: Path, on_file=None, mode: str = "suave",
             stop=None, on_progress=None) -> tuple[ScanReport, float]:
    """Escaneia em processos separados: a janela nunca trava, em nenhum modo."""
    workers, priority = mode_settings(mode)
    started = time.monotonic()
    report = scan_parallel(Path(folder), workers=workers, priority=priority,
                           db_path=default_db_path(), on_file=on_file, stop=stop,
                           on_progress=on_progress, trusted=allowlist.load())
    return report, time.monotonic() - started


def save_report(report: ScanReport, elapsed: float) -> Path:
    data = report.to_dict()
    data["elapsed_s"] = round(elapsed, 2)
    data["generated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    path = reports_dir() / f"relatorio-{datetime.now():%Y%m%d-%H%M%S}.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def format_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return f"{n:.1f} TB"


def progress_text(st: dict, elapsed: float) -> str:
    """Texto da linha de status durante o scan."""
    mins, secs = divmod(int(elapsed), 60)
    parts = [f"{mins:02d}:{secs:02d}"]
    if st["listing_done"]:
        pct = 100 * st["done_bytes"] / st["listed_bytes"] if st["listed_bytes"] else 100
        parts.append(f"{st['done_files']} de {st['listed_files']} arquivos "
                     f"({format_bytes(st['done_bytes'])} de {format_bytes(st['listed_bytes'])}, "
                     f"{pct:.0f}%)")
    else:
        parts.append(f"{st['done_files']} analisados, {st['listed_files']} encontrados até agora "
                     f"({format_bytes(st['listed_bytes'])})")
    if st.get("in_flight"):
        name, size = st["in_flight"][0]
        parts.append(f"em análise: {st['in_flight_count']} · maior: {Path(name).name} "
                     f"({format_bytes(size)})")
    return " · ".join(parts)


def skipped_summary(report: ScanReport) -> dict[str, int]:
    out: dict[str, int] = {}
    for s in report.skipped:
        reason = s["reason"].split(" (")[0]
        out[reason] = out.get(reason, 0) + 1
    return out


# --- painel ------------------------------------------------------------------
def mask_path(path: str, home: str | Path | None = None) -> str:
    """Troca a pasta do usuário por ~ (não expõe o nome de usuário)."""
    home_s = home if isinstance(home, str) else str(home or Path.home())
    if path.lower().startswith(home_s.lower()):
        return "~" + path[len(home_s):]
    return path


def build_payload(report: ScanReport, elapsed: float, mask: bool = True,
                  host: str | None = None, limit: int = MAX_FLAGGED) -> dict:
    """Resumo enviado ao painel: só os suspeitos, sem a lista completa de arquivos."""
    fix = mask_path if mask else (lambda p: p)
    flagged = report.flagged
    summary = report.to_dict()["summary"]
    return {
        "v": 1,
        "tool": "hashscan",
        "version": __version__,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "host": host if host is not None else socket.gethostname(),
        "root": fix(report.root),
        "elapsed_s": round(elapsed, 2),
        "summary": summary,
        "flagged": [dict(asdict(f), path=fix(f.path)) for f in flagged[:limit]],
        "truncated": max(0, len(flagged) - limit),
        "skipped_by_reason": skipped_summary(report),
        "skipped": [{"path": fix(s["path"]), "reason": s["reason"]}
                    for s in report.skipped[:MAX_SKIPPED_SAMPLE]],
    }


def encode_payload(payload: dict) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(gzip.compress(raw, mtime=0)).decode("ascii").rstrip("=")


def decode_payload(text: str) -> dict:
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return json.loads(gzip.decompress(data))


def write_launcher(url: str, path: Path) -> Path:
    """HTML local que redireciona para o painel.

    Abrir uma URL enorme direto pelo Windows esbarra no limite de tamanho da
    linha de comando; um arquivo local que faz o redirecionamento não tem esse
    limite. O que vem depois do # nunca é enviado ao servidor.
    """
    target = json.dumps(url).replace("</", "<\\/")
    path.write_text(
        "<!doctype html><meta charset='utf-8'><title>Abrindo o painel…</title>"
        f"<script>location.replace({target});</script>"
        "<p>Abrindo o painel do hashscan…</p>",
        encoding="utf-8",
    )
    return path


def panel_link(report: ScanReport, elapsed: float, cfg: dict) -> str | None:
    """Endereço do painel com o resumo embutido, ou None se ficar grande demais."""
    encoded = encode_payload(build_payload(report, elapsed, mask=cfg.get("mask_paths", True)))
    if len(encoded) > MAX_FRAGMENT:
        return None
    return cfg.get("panel_url", PANEL_URL).split("#")[0] + "#r=" + encoded


def open_panel(url: str | None, cfg: dict) -> None:
    if url is None:
        webbrowser.open(cfg.get("panel_url", PANEL_URL))
        return
    launcher = write_launcher(url, reports_dir() / "abrir-painel.html")
    webbrowser.open(launcher.as_uri())
