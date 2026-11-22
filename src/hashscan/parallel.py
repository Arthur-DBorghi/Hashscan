"""Varredura em processos separados, com modos de intensidade.

Por que processos e não threads: o YARA-X e o laço do Python seguram o GIL,
então threads não aceleram e ainda travam a janela do agente. Cada processo
tem o seu próprio Python, a sua base (só leitura) e as suas regras.

Modos:
- suave: 1 processo em "modo de fundo" do Windows (CPU e disco com prioridade
  baixa). O computador continua leve enquanto escaneia.
- equilibrado: metade dos núcleos, prioridade abaixo do normal.
- rapido: todos os núcleos menos um, prioridade normal.
"""

import multiprocessing as mp
import os
import sys
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from pathlib import Path

from . import allowlist
from .db import HashDB
from .scanner import ScanReport, analyze_file
from .walker import DEFAULT_EXCLUDES, SkippedFile, iter_files
from .yara_engine import DEFAULT_MAX_SIZE, YaraEngine

MODES = ("suave", "equilibrado", "rapido")
MODE_LABELS = {"suave": "Suave", "equilibrado": "Equilibrado", "rapido": "Rápido"}


def mode_settings(mode: str, cpu: int | None = None) -> tuple[int, str]:
    """(nº de processos, prioridade) de cada modo."""
    cpu = cpu or os.cpu_count() or 2
    if mode == "suave":
        return 1, "low"
    if mode == "equilibrado":
        return max(1, cpu // 2), "below"
    if mode == "rapido":
        return max(1, cpu - 1), "normal"
    raise ValueError(f"modo desconhecido: {mode}")


def set_priority(level: str) -> None:
    """Baixa a prioridade do processo atual. Falhas são ignoradas."""
    try:
        if sys.platform == "win32":
            import ctypes
            k32 = ctypes.windll.kernel32
            flags = {"low": 0x00100000,     # PROCESS_MODE_BACKGROUND_BEGIN (CPU + disco)
                     "below": 0x00004000}   # BELOW_NORMAL_PRIORITY_CLASS
            if level in flags:
                k32.SetPriorityClass(k32.GetCurrentProcess(), flags[level])
        else:
            os.nice({"low": 15, "below": 5}.get(level, 0))
    except Exception:
        pass


# --- dentro de cada processo -------------------------------------------------
_worker: dict = {}


def _init_worker(db_path: str | None, rules_dir: str | None, use_yara: bool, priority: str,
                 yara_max_size: int | None = DEFAULT_MAX_SIZE, use_heuristics: bool = True):
    set_priority(priority)
    _worker["heur"] = use_heuristics
    _worker["db"] = HashDB(Path(db_path), readonly=True) if db_path else None
    _worker["yara"] = (YaraEngine(Path(rules_dir) if rules_dir else None, yara_max_size)
                       if use_yara else None)


def _analyze_batch(paths: list[str]):
    return [analyze_file(Path(p), _worker["db"], _worker["yara"], _worker["heur"]) for p in paths]


BATCH_FILES = 32               # arquivos por lote enviado a um processo
BATCH_BYTES = 64 * 1024 ** 2   # ...ou até somar 64 MB (arquivo grande vai quase sozinho)


# --- coordenação ---------------------------------------------------------------
def scan_parallel(
    root: Path,
    workers: int = 1,
    priority: str = "low",
    excludes: tuple[str, ...] = DEFAULT_EXCLUDES,
    max_size: int | None = None,
    db_path: Path | None = None,
    rules_dir: Path | None = None,
    use_yara: bool = True,
    on_file=None,
    stop: threading.Event | None = None,
    on_progress=None,
    yara_max_size: int | None = DEFAULT_MAX_SIZE,
    use_heuristics: bool = True,
    trusted: set[str] | dict | None = None,
) -> ScanReport:
    """Igual a scanner.scan, mas em `workers` processos.

    `stop`: se for acionado, encerra os processos na hora (sem esperar arquivos
    grandes terminarem) e devolve o que já foi analisado (report.cancelled = True).
    `on_progress(dict)`: chamado ~2x por segundo com contagens e arquivos em análise.
    """
    report = ScanReport(root=str(root))
    report.cancelled = False
    if use_yara:
        YaraEngine(rules_dir)  # erro de regra aparece aqui, antes de abrir os processos
    db_arg = str(db_path) if db_path and Path(db_path).exists() else None

    ctx = mp.get_context("spawn")  # igual no Windows e no Linux
    in_flight = workers * 2  # limita a fila: pouca memória e o "Parar" responde rápido
    pending: dict = {}  # future -> [(caminho, tamanho), ...]
    batch: list[tuple[str, int]] = []
    batch_bytes = 0
    stats = {"listed_files": 0, "listed_bytes": 0, "done_files": 0, "done_bytes": 0,
             "listing_done": False, "in_flight": []}
    last_progress = 0.0

    def progress(force: bool = False):
        nonlocal last_progress
        if on_progress is None:
            return
        now = time.monotonic()
        if not force and now - last_progress < 0.5:
            return
        last_progress = now
        flying = sorted((f for files in pending.values() for f in files),
                        key=lambda f: -f[1])
        on_progress(dict(stats, in_flight=flying[:5], in_flight_count=len(flying)))

    def stopped() -> bool:
        return stop is not None and stop.is_set()

    def drain(block: bool):
        """Recolhe lotes prontos. Bloqueando, acorda a cada 0,5 s para checar o Parar."""
        if not pending:
            return
        while True:
            done, _ = wait(list(pending), timeout=0.5 if block else 0,
                           return_when=FIRST_COMPLETED)
            if done or not block or stopped():
                break
            progress()
        for fut in done:
            files = pending.pop(fut)
            stats["done_files"] += len(files)
            stats["done_bytes"] += sum(size for _, size in files)
            for result, skipped in fut.result():
                report.skipped.extend(skipped)
                if result is not None:
                    if trusted:
                        allowlist.apply(result, trusted)
                    report.files.append(result)
                    if on_file:
                        on_file(result)
        progress()

    def submit(pool):
        nonlocal batch, batch_bytes
        fut = pool.submit(_analyze_batch, [path for path, _ in batch])
        pending[fut] = batch
        batch, batch_bytes = [], 0

    with ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_init_worker,
                             initargs=(db_arg, str(rules_dir) if rules_dir else None,
                                       use_yara, priority, yara_max_size,
                                       use_heuristics)) as pool:
        for item in iter_files(Path(root), excludes, max_size):
            if stopped():
                break
            if isinstance(item, SkippedFile):
                report.skipped.append({"path": str(item.path), "reason": item.reason})
                continue
            try:
                size = item.stat().st_size
            except OSError:
                size = 0
            batch.append((str(item), size))
            batch_bytes += size
            stats["listed_files"] += 1
            stats["listed_bytes"] += size
            if len(batch) >= BATCH_FILES or batch_bytes >= BATCH_BYTES:
                submit(pool)
                while len(pending) >= in_flight and not stopped():
                    drain(block=True)
            progress()
        if batch and not stopped():
            submit(pool)
        stats["listing_done"] = not stopped()
        progress(force=True)
        while pending and not stopped():
            drain(block=True)

        if stopped() and (pending or not stats["listing_done"]):
            report.cancelled = True
            # Encerra os processos na hora: um arquivo de vários GB não segura o Parar.
            for fut in pending:
                fut.cancel()
            for proc in list((getattr(pool, "_processes", None) or {}).values()):
                try:
                    proc.terminate()
                except Exception:
                    pass
            pool.shutdown(wait=True, cancel_futures=True)
        progress(force=True)
    report.files.sort(key=lambda f: f.path)  # ordem estável, igual à versão sem processos
    return report
