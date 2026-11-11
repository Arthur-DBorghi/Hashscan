"""Linha de progresso simples, sem dependências.

Só aparece quando a saída de erro é um terminal (não suja logs nem
arquivos redirecionados) e é redesenhada no máximo 10 vezes por segundo.
"""

import shutil
import sys
import time


class Progress:
    def __init__(self, stream=None, enabled: bool | None = None, interval: float = 0.1):
        self.stream = stream or sys.stderr
        if enabled is None:
            enabled = hasattr(self.stream, "isatty") and self.stream.isatty()
        self.enabled = enabled
        self.interval = interval
        self.count = 0
        self.flagged = 0
        self._last = 0.0
        self._drawn = False

    def update(self, path: str, flagged: bool = False) -> None:
        self.count += 1
        self.flagged += int(flagged)
        if not self.enabled:
            return
        now = time.monotonic()
        if now - self._last < self.interval:
            return
        self._last = now
        width = shutil.get_terminal_size((80, 20)).columns - 1
        prefix = f"{self.count} arquivo(s), {self.flagged} suspeito(s) | "
        room = max(10, width - len(prefix))
        if len(path) > room:
            path = "…" + path[-(room - 1):]
        self.stream.write("\r" + (prefix + path).ljust(width)[:width])
        self.stream.flush()
        self._drawn = True

    def clear(self) -> None:
        """Apaga a linha de progresso (chamar antes de imprimir outra coisa)."""
        if self.enabled and self._drawn:
            width = shutil.get_terminal_size((80, 20)).columns - 1
            self.stream.write("\r" + " " * width + "\r")
            self.stream.flush()
            self._drawn = False
