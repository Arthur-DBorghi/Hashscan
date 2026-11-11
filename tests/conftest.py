import pytest


@pytest.fixture(autouse=True)
def pasta_hashscan_isolada(monkeypatch, tmp_path_factory):
    """Nenhum teste lê ou grava a base/chave reais do usuário."""
    home = tmp_path_factory.mktemp("hashscan_home")
    monkeypatch.setenv("HASHSCAN_HOME", str(home))
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    return home
