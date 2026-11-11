"""Heurísticas simples: olham o nome e o começo do arquivo, sem regras YARA.

- Executavel_Disfarcado (high): conteúdo é programa (Windows/Linux/macOS), mas a
  extensão diz documento, imagem ou mídia. Ex.: "foto.jpg" que é um .exe.
- Nome_Com_RTLO (high): nome com o caractere invisível U+202E, que inverte o
  texto na tela ("fatura‮fdp.exe" aparece como "fatura exe.pdf").
- Extensao_Dupla (medium): "nota.pdf.exe" — o Windows esconde a última extensão.
- Texto_Com_Conteudo_Aleatorio (medium): arquivo de texto (.txt, .csv, .ps1...)
  cujo conteúdo parece criptografado. É o que sobra depois de um ransomware.
- Executavel_Empacotado (low): programa com entropia alta (compactado ou
  criptografado). Instaladores legítimos também são assim: só um indício.

Entropia de Shannon: 0 = sempre o mesmo byte; 8 = bytes totalmente aleatórios.
Texto comum fica entre 4 e 5,5; zip, jpg e dados criptografados, perto de 8.
"""

import math
import struct
from pathlib import Path

HEADER_BYTES = 1024
SAMPLE_BYTES = 256 * 1024     # amostra para a entropia (rápido mesmo em arquivo grande)
TEXT_MIN_SIZE = 4096          # texto muito curto não dá entropia confiável
TEXT_ENTROPY = 7.5
PACKED_ENTROPY = 7.2
RTLO = "‮"

DISGUISE_EXTS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf", "txt", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "ico", "heic",
    "mp3", "mp4", "wav", "avi", "mkv", "mov", "wmv",
}
EXEC_EXTS = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
             "ps1", "hta", "msi", "lnk", "cpl", "jar"}
TEXT_EXTS = {"txt", "csv", "log", "md", "json", "xml", "html", "htm", "ini", "cfg", "yaml", "yml",
             "ps1", "bat", "cmd", "vbs", "js", "py", "sql", "rtf"}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in (data.count(b) for b in range(256)) if c)


def executable_kind(header: bytes) -> str | None:
    """'Windows', 'Linux' ou 'macOS' se o começo do arquivo for um programa."""
    if header[:2] == b"MZ" and len(header) >= 0x40:
        pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
        if pe_offset + 4 <= len(header) and header[pe_offset:pe_offset + 4] == b"PE\0\0":
            return "Windows"
        return None  # "MZ" sem cabeçalho PE: pode ser só texto começando com MZ
    if header[:4] == b"\x7fELF":
        return "Linux"
    if header[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
                      b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macOS"
    return None


def _finding(rule: str, severity: str, detail: str) -> dict:
    return {"type": "heuristic", "rule": f"heur.{rule}", "severity": severity,
            "detail": f"heurística {rule}: {detail}"}


def check_name(name: str) -> list[dict]:
    out = []
    if RTLO in name:
        out.append(_finding("Nome_Com_RTLO", "high",
                            "nome com caractere que inverte o texto na tela (U+202E)"))
    parts = [p.strip().lower() for p in name.split(".")]
    if len(parts) >= 3 and parts[-1] in EXEC_EXTS and parts[-2] in DISGUISE_EXTS:
        out.append(_finding("Extensao_Dupla", "medium",
                            f"parece .{parts[-2]}, mas é .{parts[-1]}"))
    return out


def analyze(path: Path, size: int) -> list[dict]:
    findings = check_name(path.name)
    ext = path.suffix.lower().lstrip(".")
    with path.open("rb") as f:
        sample = f.read(SAMPLE_BYTES)
    kind = executable_kind(sample[:HEADER_BYTES])

    if kind and ext in DISGUISE_EXTS:
        findings.append(_finding("Executavel_Disfarcado", "high",
                                 f"programa de {kind} com extensão .{ext}"))
    elif kind:
        e = entropy(sample)
        if e >= PACKED_ENTROPY:
            findings.append(_finding("Executavel_Empacotado", "low",
                                     f"programa compactado ou criptografado (entropia {e:.2f})"))
    elif ext in TEXT_EXTS and size >= TEXT_MIN_SIZE:
        e = entropy(sample)
        if e >= TEXT_ENTROPY:
            findings.append(_finding("Texto_Com_Conteudo_Aleatorio", "medium",
                                     f".{ext} com conteúdo que parece criptografado "
                                     f"(entropia {e:.2f})"))
    return findings
