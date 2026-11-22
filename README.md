# hashscan

Scanner de arquivos feito para **estudo e portfólio**. Varre uma pasta e aponta arquivos suspeitos por:

1. **Hash conhecido:** compara o SHA-256 de cada arquivo com a lista pública do MalwareBazaar.
2. **Regras YARA-X:** procura padrões como PowerShell codificado ou script que baixa e executa.
3. **Heurísticas:** nome enganoso, programa disfarçado de documento e conteúdo que parece criptografado.

> **Não é antivírus.** Não roda em tempo real, não remove ameaças e não substitui o Microsoft Defender ou similar. Um alerta quer dizer "vale olhar", não "é vírus".

```
$ hashscan scan ./downloads
[!] HIGH   downloads/instalar.ps1: regra YARA Script_Download_And_Execute: Script que baixa um arquivo da internet e executa

2 arquivo(s) escaneado(s) em 0.0 s (2892/s), 0 ignorado(s), 1 suspeito(s).
Alertas: 1 high
```

## Agente para Windows (com janela)
Para quem não quer usar o terminal: baixe o instalador `hashscan-agente-setup-*.exe`
(gerado pelo GitHub Actions, em **Actions → agente-windows → Artifacts**) e instale.
Não precisa de administrador.

1. Na primeira vez, ele pede a **Auth-Key do abuse.ch** e guarda criptografada pelo Windows (DPAPI), só para o seu usuário.
2. **Atualizar base** baixa a lista de hashes; **Escanear** varre a pasta escolhida, na intensidade escolhida (**Suave** por padrão, **Equilibrado** ou **Rápido**). O scan roda em processos separados, então a janela não trava; **Parar** interrompe e mostra o resultado parcial.
3. Ao terminar, salva o relatório em `C:\Users\<você>\.hashscan\relatorios` e abre o **painel web** com o resultado.

> O Windows SmartScreen pode avisar "o Windows protegeu o computador", porque o instalador não tem assinatura digital (paga). Clique em **Mais informações → Executar assim mesmo**.

## Painel web
Página estática na Cloudflare (`web/`), sem banco e sem servidor: o resultado chega no endereço depois do `#`, que o navegador nunca envia ao servidor. Detalhes e como publicar em [web/README.md](web/README.md).

## Instalação (linha de comando)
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
hashscan scan ./pasta --modo suave        # 1 processo, prioridade baixa (PC continua leve)
hashscan scan ./pasta --modo rapido       # todos os núcleos menos um
hashscan scan ./pasta -j 4                # escolhe o número de processos
```

### Intensidade
| Modo | Processos | Prioridade |
|---|---|---|
| `suave` | 1 | modo de fundo do Windows (CPU e disco baixos) |
| `equilibrado` | metade dos núcleos | abaixo do normal |
| `rapido` | núcleos − 1 | normal |

Usa processos, não threads: o YARA-X segura o GIL do Python, então threads não aceleram. Os arquivos vão em lotes (32 arquivos ou 64 MB) para reduzir o custo de comunicação. Em teste com 3.000 arquivos e 2 núcleos: 1,6 s num processo, 0,8 s com 2.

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

Arquivos acima de 16 MB passam só pelo hash (`--yara-max-size` muda; `0` = sem limite): todas as regras embutidas são para arquivos pequenos, e passar o YARA num ISO de vários GB só estoura o tempo limite de 10 s.

As regras de PowerShell e download também aparecem em ferramentas legítimas. A assinatura do EICAR fica dividida e em hexadecimal na regra, para o próprio antivírus não apagar o arquivo.

## Heurísticas
Olham o nome e o começo do arquivo (até 256 KB), sem regras YARA. `--no-heuristics` desliga.

| Heurística | Severidade | O que procura |
|---|---|---|
| `Executavel_Disfarcado` | high | programa (Windows, Linux ou macOS) com extensão de documento, imagem ou mídia — ex.: `foto.jpg` que é `.exe` |
| `Nome_Com_RTLO` | high | caractere invisível U+202E que inverte o nome na tela (`fatura‮fdp.exe` aparece como `fatura exe.pdf`) |
| `Extensao_Dupla` | medium | `nota.pdf.exe` (o Windows esconde a última extensão) |
| `Texto_Com_Conteudo_Aleatorio` | medium | `.txt`, `.csv`, `.ps1`… com entropia ≥ 7,5 — parece criptografado, como depois de um ransomware |
| `Executavel_Empacotado` | low | programa do Windows **sem assinatura digital** e com entropia ≥ 7,2 (compactado ou criptografado). Programas assinados ficam de fora: no primeiro teste real, 11 de 12 alertas eram instaladores legítimos assinados. Só se verifica se a assinatura existe, não se é válida |

**Entropia** (de Shannon) mede o quanto os bytes parecem aleatórios: 0 = sempre o mesmo byte, 8 = totalmente aleatório. Texto comum fica entre 3 e 5,5; zip, jpg e dados criptografados ficam perto de 8. Por isso a entropia só é usada em programas e em arquivos de texto: em imagem ou zip, ela é sempre alta.

O tipo real do arquivo vem dos primeiros bytes ("magic numbers"): `MZ` + cabeçalho `PE` (Windows), `\x7fELF` (Linux), `FEEDFACE`/`FEEDFACF` (macOS). Um texto que só começa com "MZ" não é confundido com programa.

## Lista de confiáveis
Falso positivo de um arquivo que você conhece? No painel, clique em **Confiável** e depois em **Exportar lista para o agente**. Importe o `.json` no agente (**Importar confiáveis…**) ou pelo terminal:
```bash
hashscan allowlist import hashscan-confiaveis.json
hashscan allowlist list
hashscan allowlist remove <sha256>
hashscan scan ./pasta --no-allowlist     # ignora a lista
```
A exceção vale pelo SHA-256 (o conteúdo exato: se o arquivo mudar, volta a alertar) e silencia só regras YARA e heurísticas. **Hash conhecido de malware nunca é silenciado.** A lista fica em `~/.hashscan/confiaveis.json`.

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
  heuristics.py   nome, tipo real (magic numbers) e entropia
  progress.py     linha de progresso (só em terminal)
  parallel.py     scan em vários processos, modos suave/equilibrado/rápido
  credentials.py  guarda a Auth-Key (DPAPI no Windows)
  agent/          agente com janela (core.py = lógica, gui.py = tkinter)
packaging/        PyInstaller + Inno Setup (instalador .exe)
web/              painel estático na Cloudflare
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
- Histórico de scans no painel (só se der para manter de graça).

## Créditos
- Motor de regras: [YARA-X](https://virustotal.github.io/yara-x/)
- Arquivo de teste: [EICAR](https://www.eicar.org/)
- Lista de hashes: [MalwareBazaar / abuse.ch](https://bazaar.abuse.ch/)

## Licença
MIT
