$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) {
    py -m venv (Join-Path $PSScriptRoot '.venv')
    $python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
    & $python -m pip install -r (Join-Path $PSScriptRoot 'backend\requirements.txt')
}
& $python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
