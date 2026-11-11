"""Guarda a Auth-Key do abuse.ch no computador.

No Windows, a chave é criptografada com a DPAPI (a mesma proteção que o
Windows usa para senhas salvas): só o seu usuário, nesta máquina,
consegue abrir. Em outros sistemas, vai para um arquivo legível só pelo
dono (permissão 600).
"""

import os
import sys
from pathlib import Path

from .paths import home_dir

_FILE = "abusech_key.bin"


def key_path() -> Path:
    return home_dir() / _FILE


# --- DPAPI (Windows) ---------------------------------------------------------
if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    class _Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_Blob), wintypes.LPCWSTR, ctypes.POINTER(_Blob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    _crypt32.CryptProtectData.restype = wintypes.BOOL
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_Blob), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_Blob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _UI_FORBIDDEN = 0x01

    def _call(func, data: bytes, *middle) -> bytes:
        buf = ctypes.create_string_buffer(data, len(data))
        blob_in = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        blob_out = _Blob()
        if not func(ctypes.byref(blob_in), *middle, None, None, None,
                    _UI_FORBIDDEN, ctypes.byref(blob_out)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.string_at(blob_out.pbData, blob_out.cbData)
        finally:
            _kernel32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))

    def _protect(data: bytes) -> bytes:
        return _call(_crypt32.CryptProtectData, data, "hashscan abuse.ch key")

    def _unprotect(data: bytes) -> bytes:
        return _call(_crypt32.CryptUnprotectData, data, None)
else:
    def _protect(data: bytes) -> bytes:
        return data

    def _unprotect(data: bytes) -> bytes:
        return data


# --- API ---------------------------------------------------------------------
def save_key(key: str) -> Path:
    key = key.strip()
    if not key:
        raise ValueError("chave vazia")
    path = key_path()
    path.write_bytes(_protect(key.encode("utf-8")))
    if sys.platform != "win32":
        os.chmod(path, 0o600)
    return path


def load_key() -> str | None:
    path = key_path()
    if not path.exists():
        return None
    try:
        return _unprotect(path.read_bytes()).decode("utf-8").strip() or None
    except OSError:
        return None  # ex.: arquivo copiado de outro usuário/máquina


def delete_key() -> None:
    key_path().unlink(missing_ok=True)
