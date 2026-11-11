# Gera o .exe e o instalador no seu Windows (alternativa ao GitHub Actions).
# Requer: Python 3.10+ e Inno Setup 6 (https://jrsoftware.org/isdl.php).
# Uso, na raiz do repositório:  powershell -ExecutionPolicy Bypass -File packaging\build_windows.ps1
$ErrorActionPreference = "Stop"
python -m venv .venv-build
.\.venv-build\Scripts\python -m pip install --upgrade pip
.\.venv-build\Scripts\pip install . pyinstaller
$version = .\.venv-build\Scripts\python -c "import hashscan; print(hashscan.__version__)"
.\.venv-build\Scripts\pyinstaller --noconfirm --clean --windowed --name hashscan-agente `
    --collect-data hashscan packaging\agent_entry.py
$p = Start-Process dist\hashscan-agente\hashscan-agente.exe -ArgumentList "--selftest" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "selftest do .exe falhou" }
& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" "/DAppVersion=$version" packaging\hashscan-agente.iss
Write-Host "Instalador em dist-installer\hashscan-agente-setup-$version.exe"
