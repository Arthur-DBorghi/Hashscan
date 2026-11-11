/*
  Script que baixa algo da internet e executa em seguida. É o primeiro
  passo de muitos ataques ("dropper"), mas instaladores legítimos também
  fazem isso. Por isso a regra exige as duas coisas no mesmo arquivo
  pequeno.

  Manifestos de módulo do PowerShell (.psd1) ficam de fora: eles só listam
  os comandos que o módulo oferece (ex.: Microsoft.PowerShell.Utility lista
  Invoke-WebRequest e Invoke-Expression) e não executam nada.
*/
rule Script_Download_And_Execute
{
    meta:
        description = "Script que baixa um arquivo da internet e executa"
        severity = "high"

    strings:
        // Formas comuns de baixar
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = /certutil(\.exe)?\s+[^\r\n]{0,40}-urlcache/ nocase
        $dl5 = /bitsadmin(\.exe)?\s+[^\r\n]{0,40}\/transfer/ nocase
        $dl6 = "MSXML2.XMLHTTP" nocase

        // Formas comuns de executar
        $ex1 = "Start-Process" nocase
        $ex2 = "Invoke-Expression" nocase
        $ex3 = /\bIEX\b/ nocase
        $ex4 = "WScript.Shell" nocase
        $ex5 = "ShellExecute" nocase
        $ex6 = /cmd(\.exe)?\s+\/c/ nocase

        // Manifesto de módulo do PowerShell
        $manifest1 = "CmdletsToExport" nocase
        $manifest2 = "FunctionsToExport" nocase
        $manifest3 = "ModuleVersion" nocase

    condition:
        filesize < 1MB and any of ($dl*) and any of ($ex*) and not 2 of ($manifest*)
}
