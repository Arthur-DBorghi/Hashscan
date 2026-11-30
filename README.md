# hashscan

[![tests](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/tests.yml/badge.svg)](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/tests.yml)
[![agente-windows](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/agente-windows.yml/badge.svg)](https://github.com/Arthur-DBorghi/Hashscan/actions/workflows/agente-windows.yml)

Fiz o hashscan para estudar como funciona um scanner de arquivos por dentro e para ter no portfólio. Você escolhe uma pasta, ele confere cada arquivo e aponta o que parece suspeito, de três jeitos: pelo **hash** (comparando com uma lista de malwares conhecidos), por **regras YARA-X** e por algumas **heurísticas** simples. Dá para usar por um agente com janela no Windows ou pela linha de comando, e o resultado abre num **painel web** que roda inteiro no navegador. Nada é enviado nem guardado na nuvem.

**▶ [Ver o painel com um relatório de exemplo](https://hashscan-painel.arthur-defborghi.workers.dev/#exemplo)** · [Como funciona](https://hashscan-painel.arthur-defborghi.workers.dev/como-funciona)

> **Isto não é um antivírus.** Ele não fica protegendo o PC em tempo real, não apaga nada e não substitui o Microsoft Defender. Quando ele marca um arquivo, quer dizer "vale dar uma olhada", não "é vírus".

<details>
<summary><b>In English</b></summary>

hashscan is a study/portfolio file scanner. A Windows agent (with an installer) or a Python CLI walks a folder and flags files by **known malware hashes** (MalwareBazaar), **YARA-X rules** and **heuristics** (executables disguised as documents, RTLO file names, double extensions, text files that look encrypted, unsigned packed executables). Scans run in separate processes with gentle/balanced/fast modes. Results open in a static web dashboard on Cloudflare that never sends data anywhere: the summary travels in the URL fragment (`#`), which browsers don't send to servers, and the page's CSP forbids any outgoing connection. Python, YARA-X, SQLite, tkinter, PyInstaller + Inno Setup, vanilla HTML/CSS/JS, pytest and GitHub Actions on Windows and Linux. The UI and docs are in Portuguese.
</details>

![O agente escaneia as 300 amostras de teste e abre o painel com os 29 suspeitos](docs/img/agente.gif)

<sub>O agente varrendo as [amostras de teste](#amostras-para-testar) no modo Suave e abrindo o painel: 300 arquivos, 29 suspeitos.</sub>

## O que ele procura

| Camada | Como funciona | Exemplo |
|---|---|---|
| **Hash conhecido** | calcula o SHA-256 de cada arquivo e compara com a lista do [MalwareBazaar](https://bazaar.abuse.ch/) | uma cópia exata de um malware que já foi catalogado |
| **Regras YARA-X** | 4 regras que eu escrevi e comentei, aplicadas em arquivos de até 16 MB | `powershell -enc <Base64>`, um script que baixa algo **e** executa |
| **Heurísticas** | olham o nome e os primeiros bytes do arquivo (tipo real, entropia, assinatura digital) | um `foto.jpg` que na verdade é `.exe`, `nota.pdf.exe`, um `.csv` que parece criptografado |

Expliquei cada regra e heurística em [Regras e heurísticas](#regras-e-heurísticas).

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

Todo o trabalho pesado acontece no seu computador. O agente analisa os arquivos e salva o relatório completo ali mesmo.

Quando termina, ele abre o painel levando um resumo (só os suspeitos e os ignorados) depois do `#` do endereço, em JSON compactado com gzip e base64url. Escolhi esse caminho porque o navegador nunca manda essa parte do endereço para o servidor.

O painel é um Worker da Cloudflare só com arquivos estáticos: não tem banco, não roda código no servidor e não custa nada. Para garantir, a política de segurança da página (`connect-src 'none'`) bloqueia qualquer envio de dados.

## O que eu aprendi fazendo

- **Processos em vez de threads.** Comecei com threads e a janela travava. Descobri que o YARA-X segura o GIL do Python, então as threads não aceleravam nada. Troquei por processos separados, que recebem os arquivos em lotes (32 arquivos ou 64 MB). Criei três modos: **suave** (1 processo em modo de fundo do Windows, com CPU e disco em prioridade baixa), **equilibrado** e **rápido**. O **Parar** encerra os processos na hora.
- **Ajustes que vieram do uso de verdade.** Rodei em dois PCs (83 GB em 56 s e 48 GB em 53 s) e corrigi o que apareceu:
  - os arquivos do OneDrive que ficam só na nuvem estavam sendo baixados à força;
  - ISOs de vários GB estouravam o tempo limite do YARA, então ele passou a pular arquivos acima de 16 MB;
  - um manifesto de módulo do PowerShell dava falso positivo;
  - 11 de 12 alertas de "programa empacotado" eram instaladores legítimos e assinados, então a heurística passou a ignorar programas com assinatura digital.
- **Assinatura digital lida direto do cabeçalho PE.** Fiz sem biblioteca nenhuma: leio a tabela de certificado (entrada 4 do diretório de dados, em 32 e 64 bits). Testei com o `python.exe` de verdade no Windows.
- **Privacidade desde o começo.** Os caminhos com o seu nome de usuário aparecem mascarados (`C:\Users\fulano` vira `~`). A chave do abuse.ch fica criptografada com a **DPAPI** do Windows. O histórico do painel fica no IndexedDB do seu navegador, e dá para desligar.
- **Um gabarito para conferir o resultado.** O comando `hashscan amostras` gera 300 arquivos inofensivos, dos quais 29 devem ser marcados e 271 não. Um teste automático confere os dois lados: se marcou algo que não devia (falso positivo) ou se deixou passar algo (falso negativo). O mesmo pacote vai no Release, para qualquer pessoa testar o agente.
- **Testes sem malware de verdade.** O arquivo de teste EICAR é montado numa pasta temporária, os hashes que uso são de arquivos inofensivos e os cabeçalhos de programa das heurísticas são falsos, não executam nada. Na regra, a assinatura do EICAR fica dividida e em hexadecimal, senão o próprio antivírus apagaria o arquivo da regra.
- **CI no Windows e no Linux** (Python 3.10 e 3.13) a cada push. O build do agente gera o `.exe`, roda um autoteste **dentro do executável** (carrega as regras e faz um scan com 2 processos) e só depois monta o instalador.

## Agente para Windows

Baixe o `hashscan-agente-setup-<versão>.exe` na página de [Releases](https://github.com/Arthur-DBorghi/Hashscan/releases) e instale. Não precisa ser administrador.

> O instalador não tem assinatura digital (ela é paga), então o SmartScreen do Windows pode mostrar "o Windows protegeu o computador". É só clicar em **Mais informações → Executar assim mesmo**.

1. Na primeira vez, o agente pede a **Auth-Key do abuse.ch**, que é gratuita ([crie aqui](https://auth.abuse.ch/)). Ele guarda a chave criptografada, só para o seu usuário.
2. **Atualizar base** baixa a lista de hashes. **Escanear** varre a pasta escolhida, na intensidade escolhida.
3. Quando termina, ele salva o relatório e abre o painel com o resultado.

Também tem o **Importar confiáveis…**, para trazer as exceções que você marcou no painel, e o **Chave abuse.ch…**, para trocar ou apagar a chave.

## Painel web

O agente abre o painel sozinho, mas você também pode arrastar um relatório `.json` direto em https://hashscan-painel.arthur-defborghi.workers.dev/. No painel dá para:

- ver os alertas em lista ou **agrupados por pasta**, filtrar por severidade e buscar;
- **clicar no nome de uma regra** e ler o que ela procura, se pode ser falso positivo e o que fazer;
- **comparar com o scan anterior** da mesma máquina e pasta: o que é novo ganha a etiqueta "novo" e o que sumiu aparece separado;
- ver os arquivos **ignorados**, agrupados por motivo (só na nuvem, sem acesso…), com exemplos;
- **exportar CSV** (abre direto no Excel em português) e **imprimir ou salvar em PDF**;
- abrir cada arquivo no **VirusTotal**, com um aviso de que o hash vai sair do navegador;
- marcar um falso positivo como **Confiável** e exportar essa lista para o agente.

![Painel com o relatório de exemplo](docs/img/painel-exemplo.png)

| Explicação de um alerta | Comparação e visão por pasta |
|---|---|
| ![Explicação de um alerta](docs/img/painel-explicacao.png) | ![Comparação com o scan anterior e visão por pasta](docs/img/painel-comparacao.png) |

Se quiser publicar o painel na sua conta da Cloudflare, o passo a passo está em [web/README.md](web/README.md).

## Linha de comando

Precisa do Python 3.10 ou mais novo.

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

Por causa desses códigos, dá para usar em scripts e no CI: `hashscan scan . -q || echo "revisar"`.

| Modo | Processos | Prioridade |
|---|---|---|
| `suave` (padrão do agente) | 1 | modo de fundo do Windows (CPU e disco baixos) |
| `equilibrado` | metade dos núcleos | abaixo do normal |
| `rapido` | núcleos − 1 | normal |

Se você não passar `--modo` nem `-j`, o CLI roda num processo só.

## Base de hashes (MalwareBazaar)

Para baixar a lista do MalwareBazaar, da abuse.ch, você precisa de uma **Auth-Key gratuita**. Dá para criar em https://auth.abuse.ch/.

```bash
export ABUSECH_AUTH_KEY=sua-chave        # PowerShell: $env:ABUSECH_AUTH_KEY="sua-chave"
hashscan update-db                        # últimas 48 horas
hashscan update-db --source full          # lista completa
hashscan update-db --file lista.txt       # ou importa TXT/CSV/ZIP que você já tenha
hashscan db-info
```

- O hashscan procura a chave nesta ordem: `--auth-key`, a variável `ABUSECH_AUTH_KEY` e, por último, a chave salva pelo agente.
- A abuse.ch gera a lista recente a cada 5 minutos e a completa a cada hora, e pede para ninguém baixar com mais frequência que isso. O hashscan respeita esses intervalos: se ainda não deu o tempo, ele avisa quanto falta e não baixa.
- A base fica em `~/.hashscan/hashes.db` (dá para mudar com `--db` ou `HASHSCAN_DB`). Ela guarda só os hashes; nenhum arquivo malicioso é baixado.

**Sobre os termos de uso:** os dados são da abuse.ch/Spamhaus e seguem os [Termos de Uso](https://abuse.ch/terms-of-use/), que liberam o uso gratuito para fins não comerciais, dentro do uso justo, com a **chave de cada pessoa**. Por isso não coloquei a base neste repositório nem no instalador: cada um baixa a sua.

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

Arquivos acima de 16 MB passam só pelo hash. As regras foram pensadas para arquivos pequenos, e rodar o YARA num ISO de vários GB só estoura o tempo limite de 10 s.

### Heurísticas

Elas olham só o nome e o começo do arquivo (até 256 KB). Para desligar, use `--no-heuristics`.

| Heurística | Severidade | O que procura |
|---|---|---|
| `Executavel_Disfarcado` | high | programa (Windows, Linux ou macOS) com extensão de documento, imagem ou mídia |
| `Nome_Com_RTLO` | high | caractere invisível U+202E, que inverte o nome na tela (`fatura‮fdp.exe` aparece como `fatura exe.pdf`) |
| `Extensao_Dupla` | medium | `nota.pdf.exe` (o Windows esconde a última extensão) |
| `Texto_Com_Conteudo_Aleatorio` | medium | `.txt`, `.csv`, `.ps1`… com entropia ≥ 7,5: parece criptografado, como fica depois de um ransomware |
| `Executavel_Empacotado` | low | programa do Windows **sem assinatura digital** e com entropia ≥ 7,2 (compactado ou criptografado) |

- **Entropia** (de Shannon) mede o quanto os bytes parecem aleatórios: 0 é sempre o mesmo byte e 8 é totalmente aleatório. Texto comum fica entre 3 e 5,5, e zip, jpg ou dados criptografados ficam perto de 8. Por isso só uso a entropia em programas e em arquivos de texto.
- O **tipo real** vem dos primeiros bytes: `MZ` + cabeçalho `PE` (Windows), `\x7fELF` (Linux), `FEEDFACE`/`FEEDFACF` (macOS). Um texto que só começa com "MZ" não é confundido com programa.
- Da **assinatura digital**, confiro só se ela existe, não se é válida (validar exigiria a API do Windows).

### Lista de confiáveis

Apareceu um falso positivo num arquivo que você conhece? No painel, clique em **Confiável** e depois em **Exportar lista para o agente**. Aí é só importar no agente (**Importar confiáveis…**) ou pelo terminal:

```bash
hashscan allowlist import hashscan-confiaveis.json
hashscan allowlist list
hashscan allowlist remove <sha256>
```

A exceção vale pelo SHA-256: se o arquivo mudar, ele volta a gerar alerta. Ela silencia só as regras YARA e as heurísticas. **Um hash conhecido de malware nunca é silenciado.**

## Amostras para testar

Quer ver o hashscan funcionando sem precisar caçar malware? Ele gera uma pasta com **300 arquivos inofensivos**. Desses, **29 devem ser marcados** (pelo menos um para cada regra e heurística) e 271 devem passar limpos. Entre os limpos, coloquei 10 "quase-gatilhos": arquivos que parecem suspeitos mas não são, para testar falso positivo.

**Para baixar pronto:** cada [Release](https://github.com/Arthur-DBorghi/Hashscan/releases) traz o `hashscan-amostras.zip`. Extraia, abra o agente, escolha a pasta `amostras` e clique em **Escanear**.

**Para gerar pelo CLI** (sai sempre igual):

```bash
hashscan amostras ./teste            # cria ./teste/amostras e ./teste/GABARITO.csv
hashscan scan ./teste/amostras --no-db
```

O resultado esperado é `300 arquivo(s) escaneado(s)`, `29 suspeito(s)` e `Alertas: 11 high, 15 medium, 3 low`. O `GABARITO.csv` diz o que cada arquivo deve gerar.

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

Nenhum desses arquivos é malware. Os comandos em Base64 só imprimem um texto, os endereços terminam em `.invalid` e os "programas" são só um cabeçalho, sem código nenhum. Deixei o EICAR de fora por padrão porque o antivírus do Windows costuma apagá-lo; se quiser, `hashscan amostras ./teste --eicar` acrescenta 3. Se algum arquivo sumir da pasta, foi o antivírus: dá para conferir pelo `GABARITO.csv`.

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

Nenhum teste usa malware de verdade. Um deles gera as [amostras](#amostras-para-testar), faz o scan e confere se foram marcados exatamente os 29 arquivos do gabarito, sem nenhum a mais nem a menos. Se o antivírus da máquina bloquear o EICAR temporário, esses testes aparecem como "skipped". No GitHub Actions, tudo roda no Windows e no Linux, com Python 3.10 e 3.13.

## Limitações

Como é um projeto de estudo, vale deixar claro o que ele não faz:

- **Não é antivírus.** Só varre quando você manda e não remove nada.
- O hash só pega arquivos **idênticos** aos da lista; mudou um byte, já escapa.
- São poucas regras, escritas para aprender. Falsos positivos e negativos vão acontecer.
- Não abre arquivos compactados (zip, Office com macro) para olhar o que tem dentro.
- A heurística de programa empacotado confia que a assinatura existe, mas não valida o certificado.

## Créditos

- Lista de hashes: [MalwareBazaar](https://bazaar.abuse.ch/) / abuse.ch e Spamhaus, conforme os [Termos de Uso](https://abuse.ch/terms-of-use/)
- Motor de regras: [YARA-X](https://virustotal.github.io/yara-x/) (VirusTotal)
- Arquivo de teste: [EICAR](https://www.eicar.org/)

## Licença

[MIT](LICENSE), para o código deste repositório. Os dados do MalwareBazaar seguem os termos da abuse.ch.
