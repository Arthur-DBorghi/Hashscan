import io
import json

from hashscan.cli import main
from hashscan.progress import Progress
from tests.test_yara import write_eicar


def _setup(tmp_path, monkeypatch):
    monkeypatch.setenv("HASHSCAN_DB", str(tmp_path / "nao-existe.db"))
    pasta = tmp_path / "p"
    pasta.mkdir()
    write_eicar(pasta / "eicar.com")
    (pasta / "ok.txt").write_text("nada")
    return pasta


def test_padrao_mostra_so_suspeitos(tmp_path, monkeypatch, capsys):
    pasta = _setup(tmp_path, monkeypatch)
    assert main(["scan", str(pasta)]) == 1
    cap = capsys.readouterr()
    assert "[!] INFO" in cap.out
    assert "ok.txt" not in cap.out
    assert "Alertas: 1 info" in cap.err


def test_all_lista_hashes(tmp_path, monkeypatch, capsys):
    pasta = _setup(tmp_path, monkeypatch)
    main(["scan", str(pasta), "--all"])
    assert "ok.txt" in capsys.readouterr().out


def test_quiet_so_resumo(tmp_path, monkeypatch, capsys):
    pasta = _setup(tmp_path, monkeypatch)
    assert main(["scan", str(pasta), "-q"]) == 1
    cap = capsys.readouterr()
    assert cap.out == ""
    assert "suspeito(s)" in cap.err


def test_json_tem_versao_e_severidade(tmp_path, monkeypatch):
    pasta = _setup(tmp_path, monkeypatch)
    out = tmp_path / "r.json"
    main(["scan", str(pasta), "-q", "--json", str(out)])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["tool"] == "hashscan" and data["version"]
    assert data["summary"]["by_severity"] == {"info": 1}


def test_progresso_desligado_fora_do_terminal():
    buf = io.StringIO()
    p = Progress(stream=buf)
    p.update("a.txt")
    p.clear()
    assert buf.getvalue() == "" and p.count == 1


def test_progresso_ligado_corta_caminho_longo():
    buf = io.StringIO()
    p = Progress(stream=buf, enabled=True, interval=0)
    p.update("x" * 500, flagged=True)
    linha = buf.getvalue()
    assert linha.startswith("\r1 arquivo(s), 1 suspeito(s) | …")
    assert len(linha) < 200
    p.clear()
    assert buf.getvalue().endswith("\r")
