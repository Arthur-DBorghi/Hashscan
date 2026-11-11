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
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from pathlib import Path

from .db import HashDB
from .scanner import ScanReport, analyze_file
from .walker import DEFAULT_EXCLUDES, SkippedFile, iter_files
from .yara_engine import YaraEngine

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


def _init_worker(db_path: str | None, rules_dir: str | None, use_yara: bool, priority: str):
    set_priority(priority)
    _worker["db"] = HashDB(Path(db_path), readonly=True) if db_path else None
    _worker["yara"] = YaraEngine(Path(rules_dir) if rules_dir else None) if use_yara else None


def _analyze_batch(paths: list[str]):
    return [analyze_file(Path(p), _worker["db"], _worker["yara"]) for p in paths]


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
) -> ScanReport:
    """Igual a scanner.scan, mas em `workers` processos.

    `stop`: se for acionado, para de distribuir arquivos e devolve o que já foi
    analisado (report.cancelled = True).
    """
    report = ScanReport(root=str(root))
    report.cancelled = False
    if use_yara:
        YaraEngine(rules_dir)  # erro de regra aparece aqui, antes de abrir os processos
    db_arg = str(db_path) if db_path and Path(db_path).exists() else None

    ctx = mp.get_context("spawn")  # igual no Windows e no Linux
    in_flight = workers * 2  # limita a fila: pouca memória e o "Parar" responde rápido
    pending = set()
    batch: list[str] = []
    batch_bytes = 0

    def drain(block: bool):
        nonlocal pending
        if not pending:
            return
        done, pending = wait(pending, timeout=None if block else 0, return_when=FIRST_COMPLETED)
        for fut in done:
            for result, skipped in fut.result():
                report.skipped.extend(skipped)
                if result is not None:
                    report.files.append(result)
                    if on_file:
                        on_file(result)

    with ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_init_worker,
                             initargs=(db_arg, str(rules_dir) if rules_dir else None,
                                       use_yara, priority)) as pool:
        for item in iter_files(Path(root), excludes, max_size):
            if stop is not None and stop.is_set():
                report.cancelled = True
                break
            if isinstance(item, SkippedFile):
                report.skipped.append({"path": str(item.path), "reason": item.reason})
                continue
            batch.append(str(item))
            try:
                batch_bytes += item.stat().st_size
            except OSError:
                pass
            if len(batch) >= BATCH_FILES or batch_bytes >= BATCH_BYTES:
                pending.add(pool.submit(_analyze_batch, batch))
                batch, batch_bytes = [], 0
                while len(pending) >= in_flight:
                    drain(block=True)
        if batch and not report.cancelled:
            pending.add(pool.submit(_analyze_batch, batch))
        if report.cancelled:
            for fut in pending:
                fut.cancel()
            pending = {f for f in pending if not f.cancelled()}
        while pending:
            drain(block=True)
    report.files.sort(key=lambda f: f.path)  # ordem estável, igual à versão sem processos
    return report
