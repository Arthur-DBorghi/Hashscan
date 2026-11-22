"use strict";
// Explicação de cada alerta, mostrada ao clicar na regra no painel.
// Chave: o campo "rule" do relatório (ou "hash" para hash conhecido).
window.HASHSCAN_REGRAS = {
  "hash": {
    titulo: "Hash conhecido (MalwareBazaar)",
    procura: "O SHA-256 do arquivo é idêntico ao de uma amostra de malware catalogada no MalwareBazaar (abuse.ch). Não é parecido: é o mesmo arquivo, byte a byte.",
    falso: "Raro. Pode acontecer se uma ferramenta legítima foi enviada por engano à base, ou se for um arquivo de teste.",
    fazer: "Não abra nem execute. Procure o SHA-256 no MalwareBazaar ou no VirusTotal para ver o que é, apague o arquivo e rode o antivírus do sistema.",
  },
  "eicar.EICAR_Test_File": {
    titulo: "Arquivo de teste EICAR",
    procura: "O arquivo de teste padrão da indústria (eicar.org), criado para testar antivírus sem usar vírus de verdade.",
    falso: "Não é ameaça: ele é inofensivo por definição.",
    fazer: "Nada. Se você não colocou esse arquivo aí, alguém está testando antivírus nesta máquina.",
  },
  "powershell.PowerShell_Encoded_Command": {
    titulo: "PowerShell com comando codificado",
    procura: "Uma chamada do tipo powershell -enc seguida de um texto longo em Base64. O comando real fica escondido, só aparece depois de decodificado.",
    falso: "Alguns instaladores e ferramentas de TI usam isso para evitar problemas com aspas e acentos.",
    fazer: "Decodifique o Base64 (é texto UTF-16) e leia o comando antes de rodar. Se o arquivo veio de e-mail ou download desconhecido, apague.",
  },
  "powershell.PowerShell_Decode_And_Execute": {
    titulo: "PowerShell que decodifica e executa",
    procura: "Um script que transforma Base64 em código (FromBase64String) e executa o resultado na hora (IEX / Invoke-Expression).",
    falso: "Raro em scripts comuns. Aparece em ferramentas de automação e em testes de segurança.",
    fazer: "Não execute. Leia o script e veja o que está sendo decodificado. Na dúvida, apague.",
  },
  "download_execute.Script_Download_And_Execute": {
    titulo: "Script que baixa e executa",
    procura: "O mesmo script baixa algo da internet (Invoke-WebRequest, DownloadFile, certutil, bitsadmin…) e executa (Start-Process, IEX, cmd /c…). É o primeiro passo de muitos ataques.",
    falso: "Instaladores e scripts de configuração legítimos fazem exatamente isso. Manifestos de módulo do PowerShell (.psd1) já são ignorados.",
    fazer: "Veja de onde ele baixa (o endereço está no script) e se você reconhece. Se não, não execute.",
  },
  "heur.Executavel_Disfarcado": {
    titulo: "Programa disfarçado de documento",
    procura: "Os primeiros bytes mostram que é um programa (Windows, Linux ou macOS), mas a extensão diz documento, imagem ou mídia. Ex.: foto.jpg que é .exe.",
    falso: "Quase nunca. Programa legítimo não se chama .jpg nem .pdf.",
    fazer: "Não renomeie para abrir. Apague e veja de onde veio.",
  },
  "heur.Nome_Com_RTLO": {
    titulo: "Nome com texto invertido (RTLO)",
    procura: "O nome tem o caractere invisível U+202E, que inverte o texto na tela. \"fatura[U+202E]fdp.exe\" aparece como \"fatura exe.pdf\".",
    falso: "Quase nunca. O caractere existe para idiomas escritos da direita para a esquerda, mas não aparece no meio de nome de arquivo comum.",
    fazer: "Não abra. É um truque clássico para fazer um programa parecer documento.",
  },
  "heur.Extensao_Dupla": {
    titulo: "Extensão dupla",
    procura: "Nomes como nota.pdf.exe. Com as extensões ocultas (padrão do Windows), aparece só nota.pdf.",
    falso: "Pode acontecer com arquivos renomeados por engano.",
    fazer: "Ative \"Extensões de nomes de arquivos\" no Explorador. Se for programa e você esperava um documento, apague.",
  },
  "heur.Texto_Com_Conteudo_Aleatorio": {
    titulo: "Texto com conteúdo aleatório",
    procura: "Um arquivo de texto (.txt, .csv, .ps1…) cujos bytes parecem aleatórios (entropia ≥ 7,5 de 8). Texto comum fica entre 3 e 5,5. É o que sobra depois de um ransomware criptografar o arquivo.",
    falso: "Arquivo com extensão errada (um .zip renomeado para .txt) ou exportação binária com nome de texto.",
    fazer: "Tente abrir. Se estiver ilegível e vários arquivos estiverem assim, desconecte da rede e procure ajuda: pode ser ransomware.",
  },
  "heur.Executavel_Empacotado": {
    titulo: "Programa empacotado sem assinatura",
    procura: "Um programa do Windows sem assinatura digital cujos bytes parecem aleatórios (entropia ≥ 7,2): está compactado ou criptografado. Malware faz isso para esconder o código. Programas assinados ficam de fora, porque instaladores de empresas quase sempre são assinados.",
    falso: "Programas portáteis e ferramentas pequenas costumam não ter assinatura. O hashscan só verifica se a assinatura existe, não se é válida.",
    fazer: "Veja de onde veio. Se foi do site oficial e você esperava esse programa, pode marcar como confiável.",
  },

};
