# Changelog

## 1.0.0 — 2026-11
Primeira versão.
- `scan`: varredura recursiva com SHA-256 em blocos, exclusões, limite de tamanho, sem seguir links simbólicos.
- Base local de hashes (SQLite) com `update-db` (MalwareBazaar ou arquivo local) e `db-info`.
- Regras YARA-X embutidas (EICAR, PowerShell codificado, decodifica e executa, baixa e executa), `--rules` e comando `rules`.
- Saída: só os suspeitos por padrão, `--all`, `-q`, linha de progresso, resumo por severidade, relatório JSON.
- Códigos de saída 0/1/2 para uso em scripts e CI.
