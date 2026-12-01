param([switch]$Recreate)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPath = Join-Path $ProjectRoot '.venv'
$VenvPython = Join-Path $VenvPath 'Scripts\python.exe'
$LockFile = Join-Path $ProjectRoot 'requirements-lock.txt'

function Test-CompatiblePython([string]$Executable) {
    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { return $false }
    & $Executable -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
    return ($LASTEXITCODE -eq 0)
}

if (Test-Path -LiteralPath $VenvPath) {
    $Healthy = Test-CompatiblePython $VenvPython
    if (-not $Healthy) {
        if (-not $Recreate) {
            throw "O .venv existe, mas está corrompido ou usa Python anterior ao 3.11. Execute novamente com: .\setup.ps1 -Recreate"
        }
        $ResolvedRoot = [IO.Path]::GetFullPath($ProjectRoot)
        $ResolvedVenv = [IO.Path]::GetFullPath($VenvPath)
        if ([IO.Path]::GetDirectoryName($ResolvedVenv) -ne $ResolvedRoot -or [IO.Path]::GetFileName($ResolvedVenv) -ne '.venv') {
            throw "Recusa de segurança: destino de recriação inesperado: $ResolvedVenv"
        }
        Remove-Item -LiteralPath $ResolvedVenv -Recurse -Force
    }
}

if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf)) {
    $Launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($Launcher) {
        & $Launcher.Source -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
        if ($LASTEXITCODE -ne 0) { throw 'Python 3.11 ou superior não foi encontrado pelo launcher py.' }
        & $Launcher.Source -3 -m venv $VenvPath
    } else {
        $Python = (Get-Command python -ErrorAction Stop).Source
        if (-not (Test-CompatiblePython $Python)) { throw 'Python 3.11 ou superior é obrigatório.' }
        & $Python -m venv $VenvPath
    }
}

if (-not (Test-CompatiblePython $VenvPython)) { throw 'Falha ao criar um ambiente virtual compatível.' }
& $VenvPython -m pip install --disable-pip-version-check -r $LockFile
if ($LASTEXITCODE -ne 0) { throw 'Falha na instalação das dependências fixadas.' }
& $VenvPython -m pip check
if ($LASTEXITCODE -ne 0) { throw 'pip check encontrou dependências incompatíveis.' }
& $VenvPython -c "import flask, requests, dnslib, scapy, tabulate; print('Ambiente pronto:', __import__('sys').executable)"
