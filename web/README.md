# Painel web do hashscan

Página estática que mostra o resultado de um scan. **Não tem banco nem código no servidor**:
o agente coloca o resumo no endereço, depois do `#` (que o navegador nunca envia ao servidor),
ou você arrasta um relatório `.json`. Nada fica salvo na nuvem.

## O que o painel faz
- Mostra os suspeitos em **lista** ou **por pasta**, com filtro por severidade e busca.
- Explica cada alerta (clique no nome da regra) e mostra os **ignorados** por motivo, com exemplos.
- **Histórico local** (IndexedDB, só neste navegador; pode desligar e apagar) e **comparação** automática com o scan anterior da mesma máquina e pasta: alertas novos ganham a etiqueta "novo" e os que sumiram aparecem à parte.
- Relatório de exemplo em `/#exemplo` e página `/como-funciona`.
- **Exportar CSV** (separado por `;`, com BOM: abre direto no Excel em português) e **Imprimir / PDF** (layout claro, hash completo, blocos recolhidos abertos).
- Link **VirusTotal** por arquivo, com aviso na primeira vez: o SHA-256 sai do navegador (o arquivo não).
- **Confiável**: esconde o alerta neste navegador e exporta a lista para o agente importar.

## Custo
Zero. É um Worker só com arquivos estáticos (sem `main`), e pedidos a arquivos estáticos
não contam no limite diário do plano Workers Free. Não há D1, KV nem nada cobrável.
Mesmo assim: **nunca** fazer upgrade nem cadastrar pagamento para Workers.

## Publicar na Cloudflare (uma vez)
1. Painel da Cloudflare → **Workers & Pages** → **Create** → **Import a repository**.
2. Escolha `Arthur-DBorghi/Hashscan`.
3. Configure:
   - **Project name:** `hashscan-painel`
   - **Root directory (Path):** vazio (o `wrangler.jsonc` fica na raiz do repositório e aponta para `web/public`)
   - **Build command:** vazio
   - **Deploy command:** `npx wrangler deploy`
   - **Build watch paths (opcional):** `web/*` e `wrangler.jsonc`, para não publicar a cada mudança no Python
4. Salve. A cada push no `main` que mexer em `web/`, ele publica sozinho em
   `https://hashscan-painel.<seu-subdominio>.workers.dev`.

Se o endereço final for diferente de `https://hashscan-painel.arthur-defborghi.workers.dev/`,
troque `PANEL_URL` em `src/hashscan/agent/core.py` (ou `panel_url` em
`C:\Users\<você>\.hashscan\agente.json`).

## Segurança da página
- `_headers` aplica uma CSP rígida: só scripts e estilos do próprio site e `connect-src 'none'`
  (a página não consegue enviar dados para lugar nenhum).
- Todo texto do relatório entra com `textContent` (um arquivo chamado `<img onerror=...>` aparece como texto).
- `noindex`: não aparece no Google.
- O endereço com os dados é limpo do histórico assim que a página lê o resultado.
