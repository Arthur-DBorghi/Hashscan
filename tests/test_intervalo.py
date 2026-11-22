"""O abuse.ch gera a lista recente a cada 5 min e a completa a cada hora."""
import pytest

from hashscan import feeds
from hashscan.cli import main
from hashscan.db import HashDB

T0 = 1_800_000_000.0


@pytest.fixture
def downloads(monkeypatch):
    chamadas = []

    def fake(kind, key):
        chamadas.append(kind)
        yield ("a" if kind == "recent" else "b") * 64

    monkeypatch.setattr(feeds, "fetch_malwarebazaar", fake)
    return chamadas


def test_recent_espera_5_min(tmp_path, downloads):
    with HashDB(tmp_path / "h.db") as db:
        assert feeds.update_from_malwarebazaar(db, "recent", "k", now=T0) == 1
        with pytest.raises(feeds.TooSoon) as e:
            feeds.update_from_malwarebazaar(db, "recent", "k", now=T0 + 299)
        assert e.value.wait_s == 1 and "5 min" in str(e.value)
        feeds.update_from_malwarebazaar(db, "recent", "k", now=T0 + 301)
    assert downloads == ["recent", "recent"]


def test_full_espera_1_hora_e_vale_pela_recente(tmp_path, downloads):
    with HashDB(tmp_path / "h.db") as db:
        feeds.update_from_malwarebazaar(db, "full", "k", now=T0)
        with pytest.raises(feeds.TooSoon) as e:
            feeds.update_from_malwarebazaar(db, "full", "k", now=T0 + 1800)
        assert "30 min" in str(e.value)
        with pytest.raises(feeds.TooSoon):  # a completa já trouxe a recente
            feeds.update_from_malwarebazaar(db, "recent", "k", now=T0 + 60)
        feeds.update_from_malwarebazaar(db, "recent", "k", now=T0 + 400)
        feeds.update_from_malwarebazaar(db, "full", "k", now=T0 + 3601)
    assert downloads == ["full", "recent", "full"]


def test_recente_nao_trava_a_completa(tmp_path, downloads):
    with HashDB(tmp_path / "h.db") as db:
        feeds.update_from_malwarebazaar(db, "recent", "k", now=T0)
        feeds.update_from_malwarebazaar(db, "full", "k", now=T0 + 10)
    assert downloads == ["recent", "full"]


def test_download_que_falha_nao_trava(tmp_path, monkeypatch):
    def falha(kind, key):
        raise OSError("sem internet")
        yield  # noqa

    monkeypatch.setattr(feeds, "fetch_malwarebazaar", falha)
    with HashDB(tmp_path / "h.db") as db:
        with pytest.raises(OSError):
            feeds.update_from_malwarebazaar(db, "recent", "k", now=T0)
        assert db.get_meta("fetched_recent") is None


def test_relogio_voltou_nao_trava(tmp_path, downloads):
    with HashDB(tmp_path / "h.db") as db:
        feeds.update_from_malwarebazaar(db, "recent", "k", now=T0)
        feeds.update_from_malwarebazaar(db, "recent", "k", now=T0 - 3600)
    assert len(downloads) == 2


def test_cli_avisa_e_sai_sem_erro(tmp_path, downloads, capsys):
    db = str(tmp_path / "h.db")
    assert main(["update-db", "--db", db, "--auth-key", "k"]) == 0
    assert main(["update-db", "--db", db, "--auth-key", "k"]) == 0
    assert "Tente de novo em" in capsys.readouterr().out
    assert downloads == ["recent"]
    assert main(["update-db", "--db", db, "--auth-key", "k", "--source", "full"]) == 0
    assert downloads == ["recent", "full"]


def test_agente_levanta_toosoon(downloads):
    from hashscan.agent import core
    core.update_db("k")
    with pytest.raises(feeds.TooSoon):
        core.update_db("k")
