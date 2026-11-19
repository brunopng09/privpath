#Requires -Version 5.1
<#
.SYNOPSIS
    Sobe a UI do PrivPath (FastAPI/uvicorn) servindo um dump de RBAC.

.DESCRIPTION
    Atalho para:
        .\.venv\Scripts\python.exe -m privpath serve <Paths> --port <Port>

    Use Ctrl+C para encerrar — o próprio uvicorn trata o sinal e o PowerShell
    não deixa processo pendurado (nada de Start-Process).

.PARAMETER Paths
    Arquivos ou diretórios de YAML a servir. Default: fixtures/lab.
    Para mais de um: .\demo.ps1 -Paths fixtures\lab,fixtures\safe

.PARAMETER Port
    Porta local. Default: 8000.

.EXAMPLE
    .\demo.ps1

.EXAMPLE
    .\demo.ps1 -Paths fixtures\lab -Port 8080
#>
[CmdletBinding()]
param(
    [string[]]$Paths = @("fixtures/lab"),

    [ValidateRange(1, 65535)]
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"

$repoRoot = $PSScriptRoot
$python = Join-Path $repoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $python)) {
    Write-Host "erro: venv nao encontrado em $python" -ForegroundColor Red
    Write-Host ""
    Write-Host "crie o ambiente e instale o projeto:" -ForegroundColor Yellow
    Write-Host "  python -m venv .venv"
    Write-Host '  .\.venv\Scripts\python.exe -m pip install -e ".[dev]"'
    exit 1
}

# Roda a partir da raiz do repo: `-m privpath` e o caminho default
# `fixtures/lab` são relativos a ela.
Push-Location -LiteralPath $repoRoot

$exitCode = 0
try {
    Write-Host ""
    Write-Host "PrivPath UI  ->  http://localhost:$Port" -ForegroundColor Cyan
    Write-Host "fontes       ->  $($Paths -join ', ')"
    Write-Host "Ctrl+C encerra o servidor." -ForegroundColor DarkGray
    Write-Host ""

    & $python -m privpath serve @Paths --port $Port
    $exitCode = $LASTEXITCODE
}
finally {
    Pop-Location
    Write-Host ""
    Write-Host "servidor encerrado." -ForegroundColor DarkGray
}

exit $exitCode
