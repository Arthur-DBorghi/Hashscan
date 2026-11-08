/*
  PowerShell com comando codificado em Base64 ou que decodifica e executa
  texto na hora. É uma técnica comum para esconder o que o script faz,
  mas também aparece em ferramentas legítimas: trate como "vale olhar",
  não como "é vírus".
*/
rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell chamado com comando codificado (-EncodedCommand / -enc)"
        severity = "medium"

    strings:
        // powershell ... -enc / -e / -EncodedCommand seguido de Base64 longo
        $enc = /powershell(\.exe)?[^\r\n]{0,100}\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase

    condition:
        filesize < 5MB and $enc
}

rule PowerShell_Decode_And_Execute
{
    meta:
        description = "PowerShell que decodifica Base64 e executa o resultado (IEX)"
        severity = "medium"

    strings:
        $decode1 = "FromBase64String" nocase
        $decode2 = "[System.Convert]::FromBase64" nocase
        $exec1   = /\bIEX\b/ nocase
        $exec2   = "Invoke-Expression" nocase

    condition:
        filesize < 5MB and any of ($decode*) and any of ($exec*)
}
