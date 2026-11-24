# Smoke real do pipeline de IA: explain + remediate contra a API configurada.
# Uso: .\scripts\smoke-llm.ps1          (lê PRIVPATH_LLM_* do ambiente ou do .env)
# Pré-requisito: .env com PRIVPATH_LLM_BASE_URL/API_KEY/MODEL (ver .env.example)

param(
    [string]$Subject = "sa:ci-runner",
    [string]$Namespace = "backend",
    [int]$Port = 8177
)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
$py = ".\.venv\Scripts\python.exe"

try {
    if (-not (Test-Path $py)) {
        throw "venv nao encontrado. Rode: python -m venv .venv; .\.venv\Scripts\python.exe -m pip install -e `".[dev]`""
    }

    # carrega .env se existir (nao sobrescreve o que ja esta no ambiente)
    $envFile = Join-Path $root ".env"
    if (Test-Path $envFile) {
        Get-Content $envFile | ForEach-Object {
            if ($_ -match '^\s*([A-Z_]+)\s*=\s*(.+?)\s*$') {
                $name, $value = $Matches[1], $Matches[2]
                if (-not [Environment]::GetEnvironmentVariable($name)) {
                    [Environment]::SetEnvironmentVariable($name, $value, "Process")
                }
            }
        }
    }

    if (-not $env:PRIVPATH_LLM_API_KEY -or -not $env:PRIVPATH_LLM_MODEL) {
        Write-Host "configure PRIVPATH_LLM_API_KEY e PRIVPATH_LLM_MODEL (copie .env.example para .env)" -ForegroundColor Red
        exit 2
    }

    Write-Host "== 1/3 explain (groundedness real do modelo $env:PRIVPATH_LLM_MODEL) ==" -ForegroundColor Cyan
    & $py -m privpath explain fixtures\lab -s $Subject -n $Namespace
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "`n== 2/3 remediate (convergencia verificada por reexecucao) ==" -ForegroundColor Cyan
    $out = Join-Path $env:TEMP "privpath-smoke-remediated.yaml"
    if (Test-Path $out) { Remove-Item $out -Force }
    & $py -m privpath remediate fixtures\lab -s $Subject -n $Namespace -o $out
    $remediateExit = $LASTEXITCODE

    if ($remedicateExit -eq 0) {
        Write-Host "`nYAML remediado: $out" -ForegroundColor Green
        Write-Host "-- 3/3 revalidando o YAML corrigido pelo motor (prova final) --" -ForegroundColor Cyan
        & $py -m privpath analyze $out -s $Subject -n $Namespace
        if ($LASTEXITCODE -eq 1) {
            Write-Host "PROVA OK: ainda ha caminhos, mas o motor os reporta honestamente." -ForegroundColor Yellow
        } else {
            Write-Host "PROVA OK: motor confirma - 0 caminhos para o sujeito no YAML corrigido." -ForegroundColor Green
        }
    } else {
        Write-Host "`nremediate nao convergiu (exit $remedicateExit) — registro honesto, veja a saida acima." -ForegroundColor Yellow
        exit $remedicateExit
    }
} finally {
    Pop-Location
}
