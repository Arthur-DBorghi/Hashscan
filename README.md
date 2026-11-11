# hashscan

Scanner de arquivos feito para **estudo e portfólio**. Varre uma pasta e aponta arquivos suspeitos por:

1. **Hash conhecido:** compara o SHA-256 de cada arquivo com a lista pública do MalwareBazaar.
2. **Regras YARA-X:** procura padrões como PowerShell codificado ou script que baixa e executa.

> **Não é antivírus.** Não roda em tempo real, não remove ameaças e não substitui o Microsoft Defender ou similar. Um alerta quer dizer "vale olhar", não "é vírus".

```
$ hashscan scan ./downloads
[!] HIGH   downloads/instalar.ps1: regra YARA Script_Download_And_Execute: Script que baixa um arquivo da internet e executa

2 arquivo(s) escaneado(s) em 0.0 s (2892/s), 0 ignorado(s), 1 suspeito(s).
Alertas: 1 high
```

## Instalação
Requer Python 3.10+.
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```
Ou baixe o pacote `.whl` na página de Releases e rode `pip install hashscan-1.0.0-py3-none-any.whl`.

## Uso
```bash
hashscan scan ./pasta                     # mostra só os suspeitos + resumo
hashscan scan ./pasta --all               # lista todos os arquivos com SHA-256
hashscan scan ./pasta -q --json r.json    # só o resumo; relatório completo em JSON
hashscan scan ./pasta --exclude "*.log" --max-size 50M
hashscan scan ./pasta --no-db             # só YARA
hashscan scan ./pasta --no-yara           # só hash
```

### Códigos de saída
| Código | Significado |
|---|---|
| 0 | nada suspeito |
| 1 | encontrou algo suspeito |
| 2 | erro (ex.: caminho inexistente, regra inválida) |

Isso permite usar em scripts e CI: `hashscan scan . -q || echo "revisar"`.

## Base de hashes
O MalwareBazaar (abuse.ch) exige uma **Auth-Key gratuita**: crie em https://auth.abuse.ch/.
```bash
export ABUSECH_AUTH_KEY=sua-chave        # PowerShell: $env:ABUSECH_AUTH_KEY="sua-chave"
hashscan update-db                        # últimas 48h
hashscan update-db --source full          # lista completa (no máximo 1 vez por hora)
hashscan update-db --file lista.txt       # ou importa TXT/CSV/ZIP local
hashscan db-info
```
A base fica em `~/.hashscan/hashes.db` (mude com `--db` ou `HASHSCAN_DB`). São só hashes: nenhum arquivo malicioso é baixado.

## Regras YARA-X
```bash
hashscan rules                                  # lista as regras embutidas
hashscan scan ./pasta --rules ./minhas-regras   # usa as suas (.yar/.yara)
```
| Regra | Severidade | O que procura |
|---|---|---|
| `EICAR_Test_File` | info | arquivo de teste EICAR (inofensivo) |
| `PowerShell_Encoded_Command` | medium | `powershell -enc <Base64 longo>` |
| `PowerShell_Decode_And_Execute` | medium | `FromBase64String` + `IEX`/`Invoke-Expression` |
| `Script_Download_And_Execute` | high | baixa da internet **e** executa no mesmo script |

As regras de PowerShell e download também aparecem em ferramentas legítimas. A assinatura do EICAR fica dividida e em hexadecimal na regra, para o próprio antivírus não apagar o arquivo.

## Relatório JSON
```json
{
  "tool": "hashscan", "version": "1.0.0", "root": "./pasta",
  "summary": {"scanned": 2, "skipped": 0, "flagged": 1, "by_severity": {"high": 1}},
  "files": [{"path": "...", "size": 72, "sha256": "...",
             "findings": [{"type": "yara", "rule": "download_execute.Script_Download_And_Execute",
                           "severity": "high", "detail": "..."}]}],
  "skipped": []
}
```

## Como funciona
```
pasta ─► walker (exclusões, tamanho, sem symlink)
          └─► para cada arquivo:
                SHA-256 em blocos de 1 MiB ─► base SQLite (MalwareBazaar)
                YARA-X (regras embutidas ou --rules)
          └─► relatório: terminal (suspeitos + resumo) e JSON
```
```
src/hashscan/
  cli.py          linha de comando
  scanner.py      orquestra a varredura e monta o relatório
  walker.py       percorre pastas
  hashing.py      SHA-256 em blocos
  db.py           base de hashes em SQLite
  feeds.py        download e leitura das listas (TXT, CSV, ZIP)
  yara_engine.py  compila as regras e escaneia com YARA-X
  progress.py     linha de progresso (só em terminal)
  rules/          regras .yar embutidas
tests/
```

## Testes
```bash
pytest
```
Os testes **nunca usam malware de verdade**: o EICAR é montado em tempo de execução numa pasta temporária, e a detecção por hash usa arquivos inofensivos com o hash colocado na base de propósito. Se o antivírus da máquina bloquear o EICAR, esses testes aparecem como "skipped". O GitHub Actions roda tudo no Windows e no Linux, com Python 3.10 e 3.13.

## Limitações
- Não protege em tempo real; só varre quando você manda.
- Hash só pega arquivos **idênticos** aos da lista; qualquer byte diferente escapa.
- Poucas regras YARA, escritas para estudo. Falsos positivos e negativos são esperados.
- Não abre arquivos compactados (ZIP, Office com macro) para olhar dentro.

## Próximos passos
- Heurísticas: entropia e "tipo real" do arquivo pelos primeiros bytes.
- Agente que envia o resumo para um painel web (Cloudflare Workers + D1).

## Créditos
- Motor de regras: [YARA-X](https://virustotal.github.io/yara-x/)
- Arquivo de teste: [EICAR](https://www.eicar.org/)
- Lista de hashes: [MalwareBazaar / abuse.ch](https://bazaar.abuse.ch/)

## Licença
MIT
