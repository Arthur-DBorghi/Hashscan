import os
import pathlib
import struct
import sys

import pytest

from hashscan.cli import main
from hashscan.heuristics import analyze, check_name, entropy, executable_kind
from hashscan.parallel import scan_parallel


def fake_pe(body: bytes = b"\0" * 4096, signed: bool = False, pe64: bool = True) -> bytes:
    """Cabeçalho mínimo de programa do Windows (inofensivo: não executa nada).

    signed=True preenche a tabela de certificado apontando para o fim do arquivo,
    como num programa com assinatura Authenticode.
    """
    dos = bytearray(b"MZ" + b"\0" * 0x3E)
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"\0" * 20
    opt = bytearray(240 if pe64 else 224)
    struct.pack_into("<H", opt, 0, 0x20B if pe64 else 0x10B)
    count_at, dirs_at = (108, 112) if pe64 else (92, 96)
    struct.pack_into("<I", opt, count_at, 16)
    head = bytes(dos) + b"PE\0\0" + coff
    cert = b"\x30\x82" + b"\0" * 1022  # bloco que faz o papel do certificado
    total = len(head) + len(opt) + len(body) + (len(cert) if signed else 0)
    if signed:
        struct.pack_into("<II", opt, dirs_at + 32, total - len(cert), len(cert))
    return head + bytes(opt) + body + (cert if signed else b"")


def regras(findings):
    return {f["rule"] for f in findings}


def test_entropia():
    assert entropy(b"") == 0
    assert entropy(b"a" * 1000) == 0
    assert entropy(bytes(range(256)) * 4) == pytest.approx(8.0)
    assert 2.5 < entropy("o rato roeu a roupa do rei de roma ".encode() * 50) < 5


def test_tipo_executavel():
    assert executable_kind(fake_pe()) == "Windows"
    assert executable_kind(b"\x7fELF" + b"\0" * 60) == "Linux"
    assert executable_kind(b"\xcf\xfa\xed\xfe" + b"\0" * 60) == "macOS"
    assert executable_kind(b"MZ isto e so um texto que comeca com MZ" + b" " * 64) is None
    assert executable_kind(b"%PDF-1.7") is None


def test_executavel_disfarcado(tmp_path):
    f = tmp_path / "foto.jpg"
    f.write_bytes(fake_pe())
    out = analyze(f, f.stat().st_size)
    assert regras(out) == {"heur.Executavel_Disfarcado"}
    assert out[0]["severity"] == "high" and "Windows" in out[0]["detail"]


def test_exe_normal_nao_e_marcado(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(fake_pe())
    assert analyze(f, f.stat().st_size) == []


def test_exe_empacotado(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(fake_pe(os.urandom(64 * 1024)))
    out = analyze(f, f.stat().st_size)
    assert regras(out) == {"heur.Executavel_Empacotado"} and out[0]["severity"] == "low"


@pytest.mark.parametrize("nome,esperado", [
    ("nota.pdf.exe", {"heur.Extensao_Dupla"}),
    ("Fatura.PDF   .EXE", {"heur.Extensao_Dupla"}),
    ("fatura‮fdp.exe", {"heur.Nome_Com_RTLO"}),
    ("relatorio.final.docx", set()),
    ("setup-1.2.3.exe", set()),
    ("backup.tar.gz", set()),
])
def test_nomes(nome, esperado):
    assert regras(check_name(nome)) == esperado


def test_texto_criptografado(tmp_path):
    ruim = tmp_path / "clientes.csv"
    ruim.write_bytes(os.urandom(16 * 1024))
    assert regras(analyze(ruim, ruim.stat().st_size)) == {"heur.Texto_Com_Conteudo_Aleatorio"}

    ok = tmp_path / "notas.txt"
    ok.write_text("Reunião às 10h com o time de vendas.\n" * 400, encoding="utf-8")
    assert analyze(ok, ok.stat().st_size) == []

    curto = tmp_path / "curto.txt"
    curto.write_bytes(os.urandom(1000))  # pequeno demais para julgar
    assert analyze(curto, curto.stat().st_size) == []


def test_arquivos_comuns_nao_sao_marcados(tmp_path):
    (tmp_path / "foto.jpg").write_bytes(b"\xff\xd8\xff\xe0" + os.urandom(50_000))
    (tmp_path / "doc.pdf").write_bytes(b"%PDF-1.7\n" + os.urandom(50_000))
    (tmp_path / "pacote.zip").write_bytes(b"PK\x03\x04" + os.urandom(50_000))
    for f in tmp_path.iterdir():
        assert analyze(f, f.stat().st_size) == [], f.name


def test_scan_e_cli(tmp_path, capsys):
    (tmp_path / "foto.jpg").write_bytes(fake_pe())
    (tmp_path / "ok.txt").write_text("nada")
    rep = scan_parallel(tmp_path, workers=2)
    assert [f.path.endswith("foto.jpg") for f in rep.flagged] == [True]
    assert main(["scan", str(tmp_path), "-q"]) == 1
    assert main(["scan", str(tmp_path), "-q", "--no-heuristics"]) == 0
    assert main(["scan", str(tmp_path), "-q", "-j", "1", "--no-heuristics"]) == 0


@pytest.mark.parametrize("pe64", [True, False])
def test_assinatura_detectada(pe64):
    from hashscan.heuristics import has_signature
    assinado = fake_pe(signed=True, pe64=pe64)
    assert has_signature(assinado, len(assinado))
    sem = fake_pe(pe64=pe64)
    assert not has_signature(sem, len(sem))
    # certificado apontando para fora do arquivo (arquivo cortado) não conta
    assert not has_signature(assinado, len(assinado) - 100)
    assert not has_signature(b"MZ" + b"\0" * 100, 102)


def test_empacotado_assinado_nao_e_marcado(tmp_path):
    f = tmp_path / "instalador.exe"
    f.write_bytes(fake_pe(os.urandom(64 * 1024), signed=True))
    assert analyze(f, f.stat().st_size) == []
    g = tmp_path / "loader.exe"
    g.write_bytes(fake_pe(os.urandom(64 * 1024)))
    out = analyze(g, g.stat().st_size)
    assert regras(out) == {"heur.Executavel_Empacotado"} and "sem assinatura" in out[0]["detail"]


def test_assinado_disfarcado_continua_marcado(tmp_path):
    """Assinatura só tira o 'empacotado'; programa com extensão .jpg é alerta alto do mesmo jeito."""
    f = tmp_path / "foto.jpg"
    f.write_bytes(fake_pe(signed=True))
    assert regras(analyze(f, f.stat().st_size)) == {"heur.Executavel_Disfarcado"}


@pytest.mark.skipif(sys.platform != "win32", reason="precisa de um .exe assinado de verdade")
def test_python_exe_real_e_assinado():
    from hashscan.heuristics import has_signature
    exe = pathlib.Path(sys.executable)
    data = exe.read_bytes()[:4096]
    assert has_signature(data, exe.stat().st_size), exe
