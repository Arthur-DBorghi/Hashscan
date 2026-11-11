; Instalador do hashscan agente (Inno Setup 6).
; Gerado pelo GitHub Actions (.github/workflows/agente-windows.yml) ou, no
; Windows, por packaging\build_windows.ps1.
; Instala só para o usuário atual: não pede senha de administrador.

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{6B7E2C41-9A4D-4E1B-8F33-2D5A7C0E9B14}
AppName=hashscan agente
AppVersion={#AppVersion}
AppPublisher=Arthur Borghi
AppComments=Scanner de arquivos para estudo. Não é antivírus.
DefaultDirName={localappdata}\Programs\hashscan
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist-installer
OutputBaseFilename=hashscan-agente-setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\hashscan-agente.exe
UninstallDisplayName=hashscan agente

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\hashscan-agente\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\hashscan agente"; Filename: "{app}\hashscan-agente.exe"
Name: "{autodesktop}\hashscan agente"; Filename: "{app}\hashscan-agente.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\hashscan-agente.exe"; Description: "{cm:LaunchProgram,hashscan agente}"; Flags: nowait postinstall skipifsilent

; A desinstalação não apaga C:\Users\<você>\.hashscan (chave, base e relatórios).
; Para limpar tudo, apague essa pasta à mão.
