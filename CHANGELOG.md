# Changelog

## Não lançado
- `hashscan amostras <pasta>`: gera 300 arquivos inofensivos (29 que devem ser marcados, 271 que não) com `GABARITO.csv`; `--eicar` e `--zip`. O Release passa a anexar `hashscan-amostras.zip`.
- Teste automático que escaneia as amostras e compara com o gabarito.

## 1.1.0 — em desenvolvimento
- Agente com janela para Windows (`hashscan-agente`), com instalador `.exe` (PyInstaller + Inno Setup) gerado no GitHub Actions.
- A Auth-Key do abuse.ch é pedida na primeira execução e guardada com a DPAPI do Windows; o CLI também passa a usar a chave salva.
- Painel web estático (Cloudflare Workers, sem banco): recebe o resumo pelo endereço (`#`) ou por arquivo `.json`.
- Scan em processos separados com modos `suave` (padrão do agente), `equilibrado` e `rapido`; `--modo` e `-j` no CLI; botão Parar no agente. Corrige a janela "não está respondendo" durante o scan.
- YARA só em arquivos de até 16 MB (`--yara-max-size`); acima disso, só hash. Evita "YARA falhou (timeout)" em ISOs e .zip grandes.
- Arquivos só na nuvem (OneDrive) e junções do Windows não são lidos; Parar/fechar encerra os processos na hora; progresso com % real.
- Regra de baixar e executar ignora manifestos de módulo do PowerShell (falso positivo em `Microsoft.PowerShell.Utility.psd1`).
- Heurísticas (`heuristics.py`): executável disfarçado, nome com RTLO, extensão dupla, texto com conteúdo aleatório e executável empacotado; `--no-heuristics`.
- Painel: relatório de exemplo (`/#exemplo`), explicação de cada alerta, página Como funciona, ignorados por motivo, histórico local com comparação e visão por pasta. O agente passa a mandar os ignorados (contagem e até 100 exemplos) no resumo.
- Painel: exportar CSV, imprimir/PDF, link para o VirusTotal e "Confiável" com exportação da lista. Agente e CLI importam a lista (`allowlist import|list|remove`, `--no-allowlist`); hash conhecido de malware nunca é silenciado.
- `Executavel_Empacotado` ignora programas do Windows com assinatura Authenticode embutida (corta o ruído de instaladores legítimos).
- Agente: log quebra linhas longas e tem barra de rolagem.
- `update-db` e o botão Atualizar base respeitam os intervalos do abuse.ch (5 min para a lista recente, 1 h para a completa).
- README reescrito (capturas do painel, diagrama, destaques técnicos, termos do MalwareBazaar); Release passa a incluir o instalador do agente.
- Pasta de dados única: `~/.hashscan` (ou `HASHSCAN_HOME`).

## 1.0.0 — 2026-11
Primeira versão.
- `scan`: varredura recursiva com SHA-256 em blocos, exclusões, limite de tamanho, sem seguir links simbólicos.
- Base local de hashes (SQLite) com `update-db` (MalwareBazaar ou arquivo local) e `db-info`.
- Regras YARA-X embutidas (EICAR, PowerShell codificado, decodifica e executa, baixa e executa), `--rules` e comando `rules`.
- Saída: só os suspeitos por padrão, `--all`, `-q`, linha de progresso, resumo por severidade, relatório JSON.
- Códigos de saída 0/1/2 para uso em scripts e CI.
