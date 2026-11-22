"use strict";
// Relatório de EXEMPLO: arquivos, hashes e máquina fictícios. Nenhum arquivo real.
(function () {
  const h = (c) => c.repeat(64).slice(0, 64);  // SHA-256 fictício
  const f = (path, size, findings) => ({ path, size, sha256: h(path.length.toString(16)), findings });
  const yara = (rule, severity, detail) => ({ type: "yara", rule, severity, detail: `regra YARA ${rule.split(".")[1]}: ${detail}` });
  const heur = (rule, severity, detail) => ({ type: "heuristic", rule: `heur.${rule}`, severity, detail: `heurística ${rule}: ${detail}` });

  window.HASHSCAN_EXEMPLO = {
    v: 1, tool: "hashscan", version: "1.1.0", example: true,
    generated_at: "2026-11-11T14:20:44-03:00",
    host: "PC-EXEMPLO", root: "~", elapsed_s: 56.8,
    summary: { scanned: 1723, skipped: 4, flagged: 9, by_severity: { high: 5, medium: 3, low: 1, info: 1 } },
    truncated: 0,
    flagged: [
      f("~\\Downloads\\boleto-novembro.pdf.exe", 482304, [
        { type: "hash", severity: "high", detail: "hash conhecido (malwarebazaar)" },
        heur("Extensao_Dupla", "medium", "parece .pdf, mas é .exe")]),
      f("~\\Downloads\\fatura‮fdp.exe", 311808, [
        heur("Nome_Com_RTLO", "high", "nome com caractere que inverte o texto na tela (U+202E)")]),
      f("~\\Downloads\\foto-viagem.jpg", 98304, [
        heur("Executavel_Disfarcado", "high", "programa de Windows com extensão .jpg")]),
      f("~\\Desktop\\instalar-impressora.ps1", 412, [
        yara("download_execute.Script_Download_And_Execute", "high", "Script que baixa um arquivo da internet e executa")]),
      f("~\\Downloads\\programa-ativador.exe", 1835008, [
        { type: "hash", severity: "high", detail: "hash conhecido (malwarebazaar)" }]),
      f("~\\AppData\\Local\\Temp\\atualizar.bat", 1290, [
        yara("powershell.PowerShell_Encoded_Command", "medium", "PowerShell chamado com comando codificado (-EncodedCommand / -enc)")]),
      f("~\\Documentos\\clientes-2026.csv", 245760, [
        heur("Texto_Com_Conteudo_Aleatorio", "medium", ".csv com conteúdo que parece criptografado (entropia 7.99)")]),
      f("~\\Downloads\\ferramenta-portatil.exe", 5242880, [
        heur("Executavel_Empacotado", "low", "programa sem assinatura digital, compactado ou criptografado (entropia 7.81)")]),
      f("~\\Downloads\\teste\\eicar.com", 68, [
        yara("eicar.EICAR_Test_File", "info", "Arquivo de teste EICAR (inofensivo)")]),
    ],
  };
})();

// Scan "anterior" do mesmo PC e pasta, para demonstrar a comparação.
(function () {
  const ex = window.HASHSCAN_EXEMPLO;
  ex.skipped_by_reason = { "só na nuvem": 3, "sem acesso": 1 };
  ex.skipped = [
    { path: "~\\OneDrive\\Fotos\\2025\\ferias.zip", reason: "só na nuvem (não baixado)" },
    { path: "~\\OneDrive\\Documentos\\contrato.pdf", reason: "só na nuvem (não baixado)" },
    { path: "~\\OneDrive\\Planilhas\\orcamento.xlsx", reason: "só na nuvem (não baixado)" },
    { path: "~\\NTUSER.DAT", reason: "sem acesso (Permission denied)" },
  ];
  const keep = ["~\\Downloads\\ferramenta-portatil.exe", "~\\Downloads\\teste\\eicar.com",
                "~\\AppData\\Local\\Temp\\atualizar.bat", "~\\Desktop\\instalar-impressora.ps1"];
  const old = ex.flagged.filter((f) => keep.includes(f.path));
  old.push({ path: "~\\Downloads\\codec-video-gratis.exe", size: 2097152, sha256: "9".repeat(64),
    findings: [{ type: "hash", severity: "high", detail: "hash conhecido (malwarebazaar)" }] });
  window.HASHSCAN_EXEMPLO_ANTERIOR = {
    tool: "hashscan", version: "1.1.0", example: true,
    generated_at: "2026-11-04T09:12:10-03:00", host: ex.host, root: ex.root, elapsed_s: 61.2,
    summary: { scanned: 1690, skipped: 4, flagged: old.length, by_severity: {} },
    flagged: old,
  };
})();
