import hashlib
import json
import os

import pytest

from hashscan.cli import main
from hashscan.hashing import sha256_file
from hashscan.scanner import scan


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "a.txt").write_text("olá")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.bin").write_bytes(os.urandom(3 * 1024 * 1024))
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("ignorar")
    (tmp_path / "debug.log").write_text("log")
    return tmp_path


def test_hash_em_blocos_igual_ao_hashlib(tree):
    f = tree / "sub" / "b.bin"
    assert sha256_file(f, chunk_size=4096) == hashlib.sha256(f.read_bytes()).hexdigest()


def test_scan_ignora_padroes(tree):
    report = scan(tree, excludes=("node_modules", "*.log"))
    nomes = sorted(os.path.basename(f.path) for f in report.files)
    assert nomes == ["a.txt", "b.bin"]


def test_limite_de_tamanho(tree):
    report = scan(tree, max_size=1024 * 1024)
    assert [os.path.basename(f.path) for f in report.files if f.path.endswith(".bin")] == []
    assert any("limite" in s["reason"] for s in report.skipped)


def test_symlink_nao_e_seguido(tree):
    try:
        (tree / "link").symlink_to(tree / "a.txt")
    except OSError:
        pytest.skip("sistema sem suporte a symlink")
    report = scan(tree)
    assert any(s["reason"] == "link simbólico" for s in report.skipped)


def test_cli_gera_json(tree, tmp_path_factory, capsys):
    out = tmp_path_factory.mktemp("out") / "r.json"
    code = main(["scan", str(tree), "--json", str(out), "-q"])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["scanned"] == 3  # a.txt, b.bin, debug.log
    assert len(data["files"][0]["sha256"]) == 64


def test_cli_caminho_inexistente(tmp_path):
    assert main(["scan", str(tmp_path / "nao-existe")]) == 2
