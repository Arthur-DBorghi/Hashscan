import hashlib
import json
import zipfile

import pytest

from hashscan.cli import main
from hashscan.db import HashDB, extract_hashes
from hashscan.feeds import read_hashes_file
from hashscan.scanner import scan

H1 = "a" * 64
H2 = "B" * 64


@pytest.fixture(autouse=True)
def isolar_ambiente(monkeypatch, tmp_path):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setenv("HASHSCAN_DB", str(tmp_path / "padrao.db"))


def test_extrai_txt_e_csv():
    linhas = [
        "# comentário",
        H1,
        '"2026-11-08 10:00:00","' + H2 + '","md5..."',
        "linha sem hash",
        "",
    ]
    assert list(extract_hashes(linhas)) == [H1, H2.lower()]


def test_add_many_ignora_repetidos(tmp_path):
    with HashDB(tmp_path / "h.db") as db:
        assert db.add_many([H1, H2], "teste") == 2
        assert db.add_many([H1], "teste") == 0
        assert db.count() == 2
        assert db.lookup(H2.lower()) == "teste"
        assert db.lookup("c" * 64) is None
        assert db.updated_at()


def test_le_zip(tmp_path):
    z = tmp_path / "lista.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("full.csv", f"# cabeçalho\n{H1}\n{H2}\n")
    assert list(read_hashes_file(z)) == [H1, H2.lower()]


def test_scan_marca_hash_plantado(tmp_path):
    pasta = tmp_path / "pasta"
    pasta.mkdir()
    alvo = pasta / "suspeito.txt"
    alvo.write_bytes(b"arquivo inofensivo com hash plantado na base")
    (pasta / "normal.txt").write_text("normal")

    with HashDB(tmp_path / "h.db") as db:
        db.add_many([hashlib.sha256(alvo.read_bytes()).hexdigest()], "teste")
        report = scan(pasta, hash_db=db)

    assert [f.path for f in report.flagged] == [str(alvo)]
    assert report.flagged[0].findings[0]["type"] == "hash"


def test_cli_update_db_por_arquivo_e_scan(tmp_path, capsys):
    pasta = tmp_path / "pasta"
    pasta.mkdir()
    alvo = pasta / "x.bin"
    alvo.write_bytes(b"conteudo")
    lista = tmp_path / "lista.txt"
    lista.write_text(hashlib.sha256(b"conteudo").hexdigest() + "\n")
    db = tmp_path / "h.db"

    assert main(["update-db", "--file", str(lista), "--db", str(db)]) == 0
    assert main(["db-info", "--db", str(db)]) == 0
    out = tmp_path / "r.json"
    assert main(["scan", str(pasta), "--db", str(db), "--json", str(out), "-q"]) == 1
    assert json.loads(out.read_text(encoding="utf-8"))["summary"]["flagged"] == 1


def test_cli_update_db_sem_chave(tmp_path, capsys):
    assert main(["update-db", "--db", str(tmp_path / "h.db")]) == 2
    assert "Auth-Key" in capsys.readouterr().err


def test_scan_sem_base_avisa_e_segue(tmp_path, capsys):
    (tmp_path / "a.txt").write_text("a")
    assert main(["scan", str(tmp_path / "a.txt"), "-q"]) == 0
    assert "update-db" in capsys.readouterr().err
