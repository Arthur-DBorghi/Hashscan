# Changelog

## 1.1.0 — em desenvolvimento
- Agente com janela para Windows (`hashscan-agente`), com instalador `.exe` (PyInstaller + Inno Setup) gerado no GitHub Actions.
- A Auth-Key do abuse.ch é pedida na primeira execução e guardada com a DPAPI do Windows; o CLI também passa a usar a chave salva.
- Painel web estático (Cloudflare Workers, sem banco): recebe o resumo pelo endereço (`#`) ou por arquivo `.json`.
- Scan em processos separados com modos `suave` (padrão do agente), `equilibrado` e `rapido`; `--modo` e `-j` no CLI; botão Parar no agente. Corrige a janela "não está respondendo" durante o scan.
- Pasta de dados única: `~/.hashscan` (ou `HASHSCAN_HOME`).

## 1.0.0 — 2026-11
Primeira versão.
- `scan`: varredura recursiva com SHA-256 em blocos, exclusões, limite de tamanho, sem seguir links simbólicos.
- Base local de hashes (SQLite) com `update-db` (MalwareBazaar ou arquivo local) e `db-info`.
- Regras YARA-X embutidas (EICAR, PowerShell codificado, decodifica e executa, baixa e executa), `--rules` e comando `rules`.
- Saída: só os suspeitos por padrão, `--all`, `-q`, linha de progresso, resumo por severidade, relatório JSON.
- Códigos de saída 0/1/2 para uso em scripts e CI.
