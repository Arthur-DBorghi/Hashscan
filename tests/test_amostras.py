import csv
import json
import sys

import pytest

from hashscan import amostras
from hashscan.cli import main


def _scan(pasta, tmp_path):
    saida = tmp_path / "relatorio.json"
    main(["scan", str(pasta), "--no-db", "--no-progress", "-q", "--json", str(saida)])
    dados = json.loads(saida.read_text(encoding="utf-8"))
    marcados = {}
    for f in dados["files"]:
        if f["findings"]:
            rel = f["path"].replace("\\", "/").split("/amostras/", 1)[1]
            marcados[rel] = {x["rule"].split(".")[-1] for x in f["findings"]}
    return dados, marcados


def test_gera_300_arquivos_e_gabarito(tmp_path):
    pasta, itens = amostras.gerar(tmp_path / "teste")
    arquivos = [p for p in pasta.rglob("*") if p.is_file()]
    assert len(arquivos) == len(itens) == amostras.TOTAL == 300
    assert len(amostras.esperados(itens)) == 29

    linhas = list(csv.DictReader((tmp_path / "teste" / "GABARITO.csv").open(encoding="utf-8-sig")))
    assert len(linhas) == 300
    assert {l["arquivo"] for l in linhas} == {a.arquivo for a in itens}


def test_resultado_e_sempre_o_mesmo(tmp_path):
    _, a = amostras.gerar(tmp_path / "a")
    _, b = amostras.gerar(tmp_path / "b")
    assert a == b
    assert (tmp_path / "a" / "amostras" / "gatilhos" / "texto-aleatorio" / "diario.txt").read_bytes() == \
           (tmp_path / "b" / "amostras" / "gatilhos" / "texto-aleatorio" / "diario.txt").read_bytes()


def test_scan_marca_exatamente_o_gabarito(tmp_path):
    pasta, itens = amostras.gerar(tmp_path / "teste")
    dados, marcados = _scan(pasta, tmp_path)

    esperado = amostras.esperados(itens)
    assert dados["summary"]["scanned"] == 300
    assert dados["summary"]["flagged"] == 29
    # nenhum falso positivo, nenhum falso negativo
    assert set(marcados) == set(esperado)
    for arquivo, regra in esperado.items():
        assert regra in marcados[arquivo], arquivo
    assert dados["summary"]["by_severity"] == {"high": 11, "medium": 15, "low": 3}


def test_quase_gatilhos_ficam_limpos(tmp_path):
    pasta, itens = amostras.gerar(tmp_path / "teste")
    _, marcados = _scan(pasta, tmp_path)
    quase = [a.arquivo for a in itens if a.arquivo.startswith("quase-gatilhos/")]
    assert len(quase) == 10
    assert not set(quase) & set(marcados)


def test_nao_sobrescreve_pasta_existente(tmp_path):
    amostras.gerar(tmp_path / "teste")
    with pytest.raises(FileExistsError):
        amostras.gerar(tmp_path / "teste")


def test_comando_amostras_cria_zip(tmp_path, capsys):
    assert main(["amostras", str(tmp_path / "teste"), "--zip"]) == 0
    assert (tmp_path / "teste.zip").exists()
    assert "29 devem ser marcados" in capsys.readouterr().out
    assert main(["amostras", str(tmp_path / "teste")]) == 2  # já existe


@pytest.mark.skipif(sys.platform == "win32", reason="o antivírus do Windows pode apagar o EICAR")
def test_eicar_opcional(tmp_path):
    pasta, itens = amostras.gerar(tmp_path / "teste", com_eicar=True)
    assert len(itens) == 303
    _, marcados = _scan(pasta, tmp_path)
    assert all("EICAR_Test_File" in marcados[f"gatilhos/eicar/{n}"]
               for n in ["teste_antivirus.txt", "eicar.com", "documento_teste.txt"])
