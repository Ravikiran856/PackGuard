param(
    [string]$ApiUrl = "http://127.0.0.1:8000"
)

$ErrorActionPreference = "Stop"
Write-Host "Installing PackGuard Agent..." -ForegroundColor Cyan

if (Get-Command pipx -ErrorAction SilentlyContinue) {
    pipx install --force $PSScriptRoot
} else {
    python -m pip install --user --upgrade $PSScriptRoot
}

[Environment]::SetEnvironmentVariable("PACKGUARD_API_URL", $ApiUrl, "User")
$env:PACKGUARD_API_URL = $ApiUrl

Write-Host "Installing pip shim..." -ForegroundColor Cyan
packguard install-shim

Write-Host ""
Write-Host "PackGuard Agent installed! Next steps:" -ForegroundColor Green
Write-Host "  1. Open a new terminal (or keep this one) and run: packguard login"
Write-Host "  2. Confirm the 6-digit code in the PackGuard mobile app"
Write-Host "  3. Start a mobile session before running pip install"
