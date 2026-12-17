# Windows PowerShell 5.1-compatible launcher for University IAM Demo.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $Python)) {
    Write-Host "[1/3] Creating Python virtual environment..." -ForegroundColor Cyan
    $PreviousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        py -3 -m venv .venv
        $VenvExitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $PreviousPreference }
    if ($VenvExitCode -ne 0 -or -not (Test-Path $Python)) {
        throw "Cannot create the virtual environment. Check that Python 3 is installed and 'py --version' works."
    }
}

Write-Host "[2/3] Checking Python dependencies..." -ForegroundColor Cyan
$DependencyCheck = "import importlib.util, sys; names=['flask','pyotp','qrcode','cryptography']; missing=[name for name in names if importlib.util.find_spec(name) is None]; print('Missing: ' + ', '.join(missing) if missing else 'All dependencies are installed'); sys.exit(1 if missing else 0)"
$PreviousPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $Python -c $DependencyCheck
    $DependencyExitCode = $LASTEXITCODE
}
finally { $ErrorActionPreference = $PreviousPreference }

if ($DependencyExitCode -ne 0) {
    Write-Host "Installing required packages..." -ForegroundColor Yellow
    $PreviousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Python -m pip install -r requirements.txt
        $InstallExitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $PreviousPreference }
    if ($InstallExitCode -ne 0) {
        throw "Could not install dependencies. Check your Internet connection, then run: .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
    }

    $PreviousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Python -c $DependencyCheck
        $DependencyExitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $PreviousPreference }
    if ($DependencyExitCode -ne 0) {
        throw "One or more dependencies are still missing. Run: .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
    }
}

Write-Host "[3/3] Starting University IAM Demo..." -ForegroundColor Cyan
Write-Host "Open http://127.0.0.1:5000 in your browser." -ForegroundColor Green
$PreviousPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $Python .\app.py
    $AppExitCode = $LASTEXITCODE
}
finally { $ErrorActionPreference = $PreviousPreference }
if ($AppExitCode -ne 0 -and $null -ne $AppExitCode) {
    Write-Host "The Flask application exited with code $AppExitCode." -ForegroundColor Red
    Write-Host "Check the Python error shown above." -ForegroundColor Yellow
}
