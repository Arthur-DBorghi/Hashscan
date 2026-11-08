/*
  Arquivo de teste EICAR: padrão da indústria, inofensivo, criado para
  testar antivírus sem usar malware de verdade (https://www.eicar.org/).

  A assinatura está dividida e em hexadecimal de propósito: se a string
  completa estivesse aqui, o próprio Defender apagaria este arquivo.
*/
rule EICAR_Test_File
{
    meta:
        description = "Arquivo de teste EICAR (inofensivo)"
        severity = "info"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"

    strings:
        // "X5O!P%@AP[4\PZX54(P^)7CC)7}$"
        $inicio = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 }
        $nome   = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"

    condition:
        // O arquivo oficial começa com a assinatura e tem no máximo 128 bytes.
        $inicio at 0 and $nome and filesize <= 128
}
