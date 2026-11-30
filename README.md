# hashscan

[![tests](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/tests.yml/badge.svg)](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/tests.yml)
[![agente-windows](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/agente-windows.yml/badge.svg)](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/agente-windows.yml)

Scanner de arquivos feito para **estudo e portfólio**: um agente para Windows (e um CLI) varre uma pasta e aponta arquivos suspeitos por **hash conhecido**, **regras YARA-X** e **heurísticas**. O resultado aparece num **painel web** que roda inteiro no navegador, **sem enviar nem guardar nada na nuvem**.

**▶ [Ver o painel com um relatório de exemplo](https://hashscan-painel.arthur-defborghi.workers.dev/#exemplo)** · [Como funciona](https://hashscan-painel.arthur-defborghi.workers.dev/como-funciona)

> **Não é antivírus.** Não protege em tempo real, não remove nada e não substitui o Microsoft Defender. Um alerta quer dizer "vale olhar", não "é vírus".

<details>
<summary><b>In English</b></summary>

hashscan is a study/portfolio file scanner. A Windows agent (with an installer) or a Python CLI walks a folder and flags files by **known malware hashes** (MalwareBazaar), **YARA-X rules** and **heuristics** (executables disguised as documents, RTLO file names, double extensions, text files that look encrypted, unsigned packed executables). Scans run in separate processes with gentle/balanced/fast modes. Results open in a static web dashboard on Cloudflare that never sends data anywhere: the summary travels in the URL fragment (`#`), which browsers don't send to servers, and the page's CSP forbids any outgoing connection. Python, YARA-X, SQLite, tkinter, PyInstaller + Inno Setup, vanilla HTML/CSS/JS, pytest and GitHub Actions on Windows and Linux. The UI and docs are in Portuguese.
</details>

![O agente escaneia as 300 amostras de teste e abre o painel com os 29 suspeitos](docs/img/agente.gif)

<sub>O agente varrendo as [amostras de teste](#amostras-para-testar) no modo Suave e abrindo o painel: 300 arquivos, 29 suspeitos.</sub>

## O que ele procura

| Camada | Como | Exemplo |
|---|---|---|
| **Hash conhecido** | SHA-256 de cada arquivo comparado com a lista do [MalwareBazaar](https://bazaar.abuse.ch/) | cópia exata de um malware já catalogado |
| **Regras YARA-X** | 4 regras próprias, comentadas, em arquivos de até 16 MB | `powershell -enc <Base64>`, script que baixa **e** executa |
| **Heurísticas** | nome do arquivo e primeiros bytes (tipo real, entropia, assinatura digital) | `foto.jpg` que é um `.exe`, `nota.pdf.exe`, `.csv` que parece criptografado |

Detalhes de cada regra e heurística em [Regras e heurísticas](#regras-e-heurísticas).

## Como funciona

```mermaid
flowchart LR
  subgraph PC["Seu computador"]
    A["Agente / CLI<br/>hash · YARA-X · heurísticas<br/>(processos separados)"] --> R["Relatório completo<br/>~/.hashscan/relatorios"]
    A -- "resumo no # do endereço" --> N["Navegador<br/>painel montado aqui"]
    N -. "histórico opcional" .-> I[("IndexedDB<br/>só neste navegador")]
  end
  subgraph CF["Cloudflare"]
    P["hashscan-painel<br/>só HTML, CSS e JS"]
  end
  P -- "página" --> N
  N -. "✕ o # nunca vai ao servidor" .-x P
```

- O agente analisa os arquivos no computador e salva o relatório completo lá.
- Ao terminar, abre o painel com um **resumo** (só os suspeitos e os ignorados) depois do `#` do endereço: JSON → gzip → base64url. O navegador não envia essa parte a servidor nenhum.
- O painel é um Worker da Cloudflare **só com arquivos estáticos**: sem banco, sem código no servidor, custo zero. A política de segurança da página (`connect-src 'none'`) impede que ela envie qualquer dado.

## Destaques técnicos

- **Scan em processos, não threads.** O YARA-X segura o GIL do Python, então threads não aceleram e travavam a janela. Os arquivos vão em lotes (32 arquivos ou 64 MB) para vários processos, com três modos: **suave** (1 processo em modo de fundo do Windows, CPU e disco com prioridade baixa), **equilibrado** e **rápido**. **Parar** encerra os processos na hora.
- **Feito a partir de uso real.** Nos testes em dois PCs (83 GB em 56 s e 48 GB em 53 s): arquivos do OneDrive "só na nuvem" deixaram de ser baixados à força, o YARA passou a pular arquivos acima de 16 MB (ISOs de vários GB estouravam o tempo limite), um manifesto de módulo do PowerShell deixou de ser falso positivo e a heurística de "programa empacotado" passou a ignorar programas com assinatura digital: 11 de 12 alertas eram instaladores legítimos assinados.
- **Assinatura digital lida no cabeçalho PE**, sem bibliotecas: a tabela de certificado (entrada 4 do diretório de dados, 32 e 64 bits). Testado com o `python.exe` real no Windows.
- **Privacidade por padrão.** Caminhos com o nome de usuário são mascarados (`C:\Users\fulano` → `~`); a chave do abuse.ch fica criptografada com a **DPAPI** do Windows; o histórico do painel fica no IndexedDB do navegador e pode ser desligado.
- **Conjunto de testes com gabarito.** `hashscan amostras` gera 300 arquivos inofensivos, 29 que devem ser marcados e 271 que não, e um teste automático confere o resultado dos dois lados (falso positivo e falso negativo). O mesmo conjunto vai no Release para qualquer pessoa testar o agente na mão.
- **Testes sem malware de verdade.** O arquivo de teste EICAR é montado em pasta temporária, hashes de arquivos inofensivos são plantados na base e os cabeçalhos de programa usados nas heurísticas são falsos (não executam nada). A assinatura do EICAR fica dividida e em hexadecimal na regra, para o próprio antivírus não apagar o arquivo.
- **CI em Windows e Linux** (Python 3.10 e 3.13) a cada push. O build do agente gera o `.exe`, roda um autoteste **dentro do executável** (regras + scan com 2 processos) e só então monta o instalador.

## Agente para Windows

Baixe `hashscan-agente-setup-<versão>.exe` na página de [Releases](https://github.com/Arthur-DBorghi/Hashscan/releases) e instale. Não precisa de administrador.

> O instalador não tem assinatura digital (é paga), então o Windows SmartScreen pode avisar "o Windows protegeu o computador". Clique em **Mais informações → Executar assim mesmo**.

1. Na primeira vez, ele pede a **Auth-Key gratuita do abuse.ch** ([criar](https://auth.abuse.ch/)) e guarda criptografada, só para o seu usuário.
2. **Atualizar base** baixa a lista de hashes. **Escanear** varre a pasta escolhida na intensidade escolhida.
3. Ao terminar, salva o relatório e abre o painel com o resultado.

Também tem **Importar confiáveis…** (exceções exportadas pelo painel) e **Chave abuse.ch…** (trocar ou apagar a chave).

## Painel web

Abra direto pelo agente ou arraste um relatório `.json` em https://hashscan-painel.arthur-defborghi.workers.dev/.

- Lista ou **agrupado por pasta**, filtro por severidade e busca.
- **Clique no nome de uma regra** para ver o que ela procura, se pode ser falso positivo e o que fazer.
- **Comparação com o scan anterior** da mesma máquina e pasta: alertas novos ganham a etiqueta "novo" e os que sumiram aparecem à parte.
- **Ignorados** por motivo (só na nuvem, sem acesso…), com exemplos.
- **Exportar CSV** (abre direto no Excel em português) e **Imprimir / PDF**.
- Link para o **VirusTotal** por arquivo, com aviso de que o hash sai do navegador.
- **Confiável**: esconde um falso positivo e exporta a lista para o agente.

![Painel com o relatório de exemplo](docs/img/painel-exemplo.png)

| Explicação de um alerta | Comparação e visão por pasta |
|---|---|
| ![Explicação de um alerta](docs/img/painel-explicacao.png) | ![Comparação com o scan anterior e visão por pasta](docs/img/painel-comparacao.png) |

Como publicar o painel na sua conta da Cloudflare: [web/README.md](web/README.md).

## Linha de comando

Requer Python 3.10+.

```bash
git clone https://github.com/Arthur-DBorghi/Hashscan.git
cd Hashscan
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
```

```bash
hashscan scan ./pasta                     # mostra só os suspeitos + resumo
hashscan scan ./pasta --all               # lista todos os arquivos com SHA-256
hashscan scan ./pasta -q --json r.json    # só o resumo; relatório completo em JSON
hashscan scan ./pasta --modo suave        # 1 processo, prioridade baixa (PC continua leve)
hashscan scan ./pasta --modo rapido       # todos os núcleos menos um
hashscan scan ./pasta -j 4                # escolhe o número de processos
hashscan scan ./pasta --exclude "*.log" --max-size 50M
hashscan scan ./pasta --no-db | --no-yara | --no-heuristics | --no-allowlist
hashscan amostras ./teste                 # gera 300 arquivos inofensivos para testar (veja abaixo)
```

```
$ hashscan scan ./downloads
[!] HIGH   downloads/instalar.ps1: regra YARA Script_Download_And_Execute: Script que baixa um arquivo da internet e executa

2 arquivo(s) escaneado(s) em 0.0 s (2892/s), 0 ignorado(s), 1 suspeito(s).
Alertas: 1 high
```

| Código de saída | Significado |
|---|---|
| 0 | nada suspeito |
| 1 | encontrou algo suspeito |
| 2 | erro (caminho inexistente, regra inválida…) |

Dá para usar em scripts e CI: `hashscan scan . -q || echo "revisar"`.

| Modo | Processos | Prioridade |
|---|---|---|
| `suave` (padrão do agente) | 1 | modo de fundo do Windows (CPU e disco baixos) |
| `equilibrado` | metade dos núcleos | abaixo do normal |
| `rapido` | núcleos − 1 | normal |

Sem `--modo` nem `-j`, o CLI roda num processo só.

## Base de hashes (MalwareBazaar)

O MalwareBazaar, da abuse.ch, exige uma **Auth-Key gratuita**: crie em https://auth.abuse.ch/.

```bash
export ABUSECH_AUTH_KEY=sua-chave        # PowerShell: $env:ABUSECH_AUTH_KEY="sua-chave"
hashscan update-db                        # últimas 48 horas
hashscan update-db --source full          # lista completa
hashscan update-db --file lista.txt       # ou importa TXT/CSV/ZIP que você já tenha
hashscan db-info
```

- A chave vem de `--auth-key`, da variável `ABUSECH_AUTH_KEY` ou da chave salva pelo agente, nessa ordem.
- O abuse.ch gera a lista recente a cada 5 minutos e a completa a cada hora, e pede para não baixar mais que isso. O hashscan **respeita esses intervalos**: antes disso, avisa quanto falta e não baixa.
- A base fica em `~/.hashscan/hashes.db` (`--db` ou `HASHSCAN_DB` mudam o local). São só hashes: nenhum arquivo malicioso é baixado.

**Termos de uso:** os dados são da abuse.ch/Spamhaus e seguem os [Termos de Uso](https://abuse.ch/terms-of-use/): uso gratuito para fins não comerciais, dentro do uso justo, com a **chave de cada usuário**. Por isso **este repositório e o instalador não incluem a base**: cada pessoa baixa a sua.

## Regras e heurísticas

### Regras YARA-X

```bash
hashscan rules                                  # lista as regras embutidas
hashscan scan ./pasta --rules ./minhas-regras   # usa as suas (.yar/.yara)
hashscan scan ./pasta --yara-max-size 0         # sem limite de tamanho (padrão: 16M)
```

| Regra | Severidade | O que procura |
|---|---|---|
| `EICAR_Test_File` | info | arquivo de teste EICAR (inofensivo) |
| `PowerShell_Encoded_Command` | medium | `powershell -enc <Base64 longo>` |
| `PowerShell_Decode_And_Execute` | medium | `FromBase64String` + `IEX`/`Invoke-Expression` |
| `Script_Download_And_Execute` | high | baixa da internet **e** executa no mesmo script (ignora manifestos de módulo `.psd1`) |

Arquivos acima de 16 MB passam só pelo hash: as regras são para arquivos pequenos, e passar o YARA num ISO de vários GB só estoura o tempo limite de 10 s.

### Heurísticas

Olham o nome e o começo do arquivo (até 256 KB). `--no-heuristics` desliga.

| Heurística | Severidade | O que procura |
|---|---|---|
| `Executavel_Disfarcado` | high | programa (Windows, Linux ou macOS) com extensão de documento, imagem ou mídia |
| `Nome_Com_RTLO` | high | caractere invisível U+202E, que inverte o nome na tela (`fatura‮fdp.exe` aparece como `fatura exe.pdf`) |
| `Extensao_Dupla` | medium | `nota.pdf.exe` (o Windows esconde a última extensão) |
| `Texto_Com_Conteudo_Aleatorio` | medium | `.txt`, `.csv`, `.ps1`… com entropia ≥ 7,5: parece criptografado, como depois de um ransomware |
| `Executavel_Empacotado` | low | programa do Windows **sem assinatura digital** e com entropia ≥ 7,2 (compactado ou criptografado) |

- **Entropia** (de Shannon) mede o quanto os bytes parecem aleatórios: 0 = sempre o mesmo byte, 8 = totalmente aleatório. Texto comum fica entre 3 e 5,5; zip, jpg e dados criptografados, perto de 8. Por isso ela só é usada em programas e textos.
- O **tipo real** vem dos primeiros bytes: `MZ` + cabeçalho `PE` (Windows), `\x7fELF` (Linux), `FEEDFACE`/`FEEDFACF` (macOS). Um texto que só começa com "MZ" não é confundido com programa.
- A **assinatura digital** é só checada quanto à presença, não à validade (isso exigiria a API do Windows).

### Lista de confiáveis

Falso positivo de um arquivo que você conhece? No painel, clique em **Confiável** e depois em **Exportar lista para o agente**. Importe no agente (**Importar confiáveis…**) ou pelo terminal:

```bash
hashscan allowlist import hashscan-confiaveis.json
hashscan allowlist list
hashscan allowlist remove <sha256>
```

A exceção vale pelo SHA-256 (se o arquivo mudar, volta a alertar) e silencia só regras YARA e heurísticas. **Hash conhecido de malware nunca é silenciado.**

## Amostras para testar

Quer ver o hashscan funcionando sem procurar malware? Ele gera uma pasta com **300 arquivos inofensivos**, sendo **29 que devem ser marcados** (um ou mais por regra e por heurística) e 271 que devem ficar limpos, entre eles 10 "quase-gatilhos" que parecem suspeitos mas não são (teste de falso positivo).

**Baixar pronto:** cada [Release](https://github.com/Arthur-DBorghi/Hashscan/releases) traz o `hashscan-amostras.zip`. Extraia, abra o agente, escolha a pasta `amostras` e clique em **Escanear**.

**Ou gerar pelo CLI** (o resultado é sempre o mesmo):

```bash
hashscan amostras ./teste            # cria ./teste/amostras e ./teste/GABARITO.csv
hashscan scan ./teste/amostras --no-db
```

Resultado esperado: `300 arquivo(s) escaneado(s)`, `29 suspeito(s)` e `Alertas: 11 high, 15 medium, 3 low`. O `GABARITO.csv` diz o que cada arquivo deve produzir.

| Pasta | Arquivos | O que dispara |
|---|---|---|
| `gatilhos/baixa-e-executa` | 4 | YARA `Script_Download_And_Execute` (high) |
| `gatilhos/powershell-codificado` | 4 | YARA `PowerShell_Encoded_Command` (medium) |
| `gatilhos/powershell-decodifica-executa` | 3 | YARA `PowerShell_Decode_And_Execute` (medium) |
| `gatilhos/executavel-disfarcado` | 4 | `Executavel_Disfarcado` (high) |
| `gatilhos/rtlo` | 3 | `Nome_Com_RTLO` (high) |
| `gatilhos/extensao-dupla` | 4 | `Extensao_Dupla` (medium) |
| `gatilhos/texto-aleatorio` | 4 | `Texto_Com_Conteudo_Aleatorio` (medium) |
| `gatilhos/executavel-empacotado` | 3 | `Executavel_Empacotado` (low) |
| `quase-gatilhos` | 10 | nada (não pode marcar) |
| demais pastas | 261 | nada (texto, CSV, JSON, HTML, scripts, logs...) |

Nada ali é malware: os payloads em Base64 só imprimem texto, os endereços usam `.invalid` e os "programas" são só um cabeçalho sem código. O arquivo EICAR fica de fora por padrão, porque o antivírus do Windows costuma apagá-lo; `hashscan amostras ./teste --eicar` acrescenta 3. Se algum arquivo sumir da pasta, foi o antivírus: confira com o `GABARITO.csv`.

## Relatório JSON

```json
{
  "tool": "hashscan", "version": "1.1.0", "root": "./pasta",
  "summary": {"scanned": 2, "skipped": 0, "flagged": 1, "trusted": 0, "by_severity": {"high": 1}},
  "files": [{"path": "...", "size": 72, "sha256": "...", "trusted": false,
             "findings": [{"type": "yara", "rule": "download_execute.Script_Download_And_Execute",
                           "severity": "high", "detail": "..."}]}],
  "skipped": []
}
```

## Estrutura

```
src/hashscan/
  cli.py          linha de comando
  scanner.py      análise de um arquivo e relatório
  parallel.py     scan em vários processos (modos suave/equilibrado/rápido)
  walker.py       percorre pastas (exclusões, sem links, pula arquivos só na nuvem)
  hashing.py      SHA-256 em blocos de 1 MiB
  heuristics.py   nome, tipo real, entropia e assinatura digital
  yara_engine.py  compila as regras e escaneia com YARA-X
  rules/          regras .yar embutidas
  db.py           base de hashes em SQLite
  feeds.py        download da lista do MalwareBazaar (com os intervalos do abuse.ch)
  allowlist.py    lista de confiáveis
  amostras.py     gera os 300 arquivos de teste e o gabarito
  credentials.py  guarda a Auth-Key (DPAPI no Windows)
  agent/          agente com janela (core.py = lógica, gui.py = tkinter)
packaging/        PyInstaller + Inno Setup (instalador .exe)
web/public/       painel estático (HTML, CSS e JS puros)
tests/            pytest
```

## Testes

```bash
pytest
```

Nenhum teste usa malware de verdade. Um deles gera as [amostras](#amostras-para-testar), escaneia e confere se foram marcados exatamente os 29 arquivos do gabarito, sem falso positivo nem falso negativo. Se o antivírus da máquina bloquear o arquivo EICAR temporário, esses testes aparecem como "skipped". No GitHub Actions, tudo roda no Windows e no Linux, com Python 3.10 e 3.13.

## Limitações

- **Não é antivírus.** Só varre quando você manda e não remove nada.
- O hash só pega arquivos **idênticos** aos da lista: um byte diferente já escapa.
- Poucas regras, escritas para estudo. Falsos positivos e negativos são esperados.
- Não abre arquivos compactados (zip, Office com macro) para olhar dentro.
- A heurística de programa empacotado confia na presença da assinatura, sem validar o certificado.

## Créditos

- Lista de hashes: [MalwareBazaar](https://bazaar.abuse.ch/) / abuse.ch e Spamhaus, conforme os [Termos de Uso](https://abuse.ch/terms-of-use/)
- Motor de regras: [YARA-X](https://virustotal.github.io/yara-x/) (VirusTotal)
- Arquivo de teste: [EICAR](https://www.eicar.org/)

## Licença

[MIT](LICENSE), para o código deste repositório. Os dados do MalwareBazaar seguem os termos da abuse.ch.
