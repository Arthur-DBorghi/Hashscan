# hashscan

Scanner de arquivos feito para estudo e portfólio. Varre uma pasta e aponta arquivos suspeitos por **hash conhecido**, **regras YARA-X** e **heurísticas simples**.

> **Não é antivírus.** Não roda em tempo real, não remove ameaças e não substitui o Microsoft Defender ou similar.

## Status
- [x] Semana 1: CLI `scan` com SHA-256 em blocos, exclusões, limite de tamanho, relatório JSON, testes e CI
- [ ] Semana 2: base de hashes (SQLite) + `update-db` (MalwareBazaar)
- [ ] Semana 3: regras YARA-X
- [ ] Semana 4: versão 1

## Como rodar
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
hashscan scan ./alguma-pasta --exclude "*.log" --max-size 50M --json report.json
pytest
```

## Códigos de saída
| Código | Significado |
|---|---|
| 0 | nada suspeito |
| 1 | encontrou algo suspeito |
| 2 | erro (ex.: caminho inexistente) |

## Estrutura
```
src/hashscan/
  cli.py       linha de comando
  scanner.py   orquestra a varredura e monta o relatório
  walker.py    percorre pastas (exclusões, limite de tamanho, sem seguir links)
  hashing.py   SHA-256 lido em blocos de 1 MiB
rules/         regras YARA (semana 3)
tests/
```

## Licença
MIT
