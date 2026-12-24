<#
.SYNOPSIS
  Run the ICS Security Console on this Windows machine, with the AI analyst built in.

.DESCRIPTION
  One process, no Docker: the web console (Devices, Incidents, Scan network tabs),
  the read-only scanner, and the AI analyst that writes "what to fix first" reviews
  with a local Ollama model.

  First run: creates a Python environment, asks you to choose a console password,
  and downloads the Ollama model if it is missing. Later runs start straight away.

  Scan results, reviews, the vulnerability database and the password hash are kept
  in %LOCALAPPDATA%\ICS-Console, outside the repository, so results from real
  networks are never committed by accident.

  Scanning a network still needs, every time: a scope, an approval/ticket number,
  and ticking "I am authorized". Only scan networks you own or are authorized to assess.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\run-console.ps1
.EXAMPLE
  .\run-console.ps1 -Model qwen3:8b -Inventory C:\sites\plant-a\site.toml -SiteName "Plant A"
.EXAMPLE
  .\run-console.ps1 -Site "Plant A"          # Plant A's data only, in %LOCALAPPDATA%\ICS-Console\sites\plant-a
  .\run-console.ps1 -Site "Plant B" -Port 8091
  .\run-console.ps1 -ListSites
#>
[CmdletBinding()]
param(
    [int]$Port = 8090,
    # 127.0.0.1 = only this laptop can open the console. Use the laptop's IP to share it on the LAN (set up TLS first).
    [string]$Bind = "127.0.0.1",
    [string]$Model = "qwen3:1.7b",
    [string]$OllamaUrl = "http://localhost:11434",
    [string]$User = "admin",
    # Optional site.toml / inventory.toml with [[assets]]: names devices and flags unknown ones.
    [string]$Inventory = "",
    [string]$SiteName = "",
    # One folder per customer site: scans, AI memory, schedules, audit log and users are kept apart.
    # A site.toml placed in that folder is used as its inventory when -Inventory is not given.
    [string]$Site = "",
    [switch]$ListSites,
    [string]$DataDir = (Join-Path $env:LOCALAPPDATA "ICS-Console"),
    [switch]$ResetPassword,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$Repo = $PSScriptRoot
$Venv = Join-Path $DataDir "venv"
$Python = Join-Path $Venv "Scripts\python.exe"
$HashFile = Join-Path $DataDir "password.hash"
$Root = $DataDir   # shared by all sites: Python environment, console password, vulnerability database
if ($ListSites) {
    if (-not (Test-Path $Python)) { Write-Host "No sites yet."; exit 0 }
    & $Python (Join-Path $Repo "monitor\sites.py") $Root
    exit 0
}
if ($Site) {
    $SiteId = (($Site.ToLower() -replace '[^a-z0-9]+', '-').Trim('-'))
    if ($SiteId.Length -gt 60) { $SiteId = $SiteId.Substring(0, 60) }
    if (-not $SiteId) { throw "Use letters or digits in the site name." }
    $DataDir = Join-Path (Join-Path $Root "sites") $SiteId
    if (-not $SiteName) { $SiteName = $Site }
    $siteToml = Join-Path $DataDir "site.toml"
    if (-not $Inventory -and (Test-Path $siteToml)) { $Inventory = $siteToml }
}

function Write-Step($text) { Write-Host "==> $text" -ForegroundColor Cyan }

New-Item -ItemType Directory -Force -Path $DataDir, (Join-Path $DataDir "scans"), (Join-Path $DataDir "analyst") | Out-Null

# --- Python environment -------------------------------------------------------
if (-not (Test-Path $Python)) {
    Write-Step "Creating Python environment in $Venv"
    $launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($launcher) { & py -3 -m venv $Venv } else { & python -m venv $Venv }
    if (-not (Test-Path $Python)) { throw "Could not create a Python environment. Install Python 3.11+ from python.org." }
}
$stamp = Join-Path $Venv "requirements.installed"
$req = Join-Path $Repo "console\requirements.txt"
if (-not (Test-Path $stamp) -or (Get-Item $req).LastWriteTime -gt (Get-Item $stamp).LastWriteTime) {
    Write-Step "Installing console requirements"
    & $Python -m pip install --quiet --disable-pip-version-check -r $req
    if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
    Set-Content -Path $stamp -Value (Get-Date -Format o) -Encoding utf8
}

# --- Login --------------------------------------------------------------------
function ConvertFrom-Secure([Security.SecureString]$secure) {
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
}

if ($ResetPassword -or -not (Test-Path $HashFile)) {
    Write-Step "Choose a password for the console (user '$User')"
    Write-Host "    At least 12 characters. Nothing is shown while you type; that is normal."
    $hash = $null
    for ($try = 1; $try -le 3 -and -not $hash; $try++) {
        $first = ConvertFrom-Secure (Read-Host "    Password" -AsSecureString)
        if ($first.Length -lt 12) { Write-Warning "Too short ($($first.Length) characters). Use at least 12."; continue }
        $second = ConvertFrom-Secure (Read-Host "    Repeat password" -AsSecureString)
        if ($first -cne $second) { Write-Warning "The two passwords do not match. Try again."; continue }
        # Hash it with the console's own code; the password goes through stdin, never the command line.
        $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $env:PYTHONIOENCODING = "utf-8"
        # PowerShell 5.1 prefixes piped text with a UTF-8 BOM: strip it, or the stored hash never matches.
        $hash = $first | & $Python -c "import sys; from werkzeug.security import generate_password_hash; print(generate_password_hash(sys.stdin.readline().lstrip(chr(0xFEFF)).rstrip('\r\n')))"
        Remove-Item Env:PYTHONIOENCODING -ErrorAction SilentlyContinue
        $first = $null; $second = $null
        if ($LASTEXITCODE -ne 0) { $hash = $null; Write-Warning "Could not hash the password." }
    }
    if (-not $hash) { throw "No password set. Run the console again to retry." }
    Set-Content -Path $HashFile -Value ($hash | Select-Object -Last 1) -Encoding ascii
    Write-Host "    Password saved (only a hash is stored, in $HashFile)."
}
$PasswordHash = (Get-Content $HashFile -Raw).Trim()

# --- Ollama -------------------------------------------------------------------
$aiModel = $Model
try {
    $tags = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 5
    if ($Model -and -not ($tags.models.name -contains $Model)) {
        Write-Step "Downloading AI model $Model (one time)"
        & ollama pull $Model
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not download $Model; reviews will be rule-based." }
    }
} catch {
    Write-Warning "Ollama is not reachable at $OllamaUrl. Start Ollama for AI reviews; until then they are rule-based."
}

# --- Settings -----------------------------------------------------------------
$env:PYTHONPATH = "$Repo;$Repo\shared"
$env:PYTHONUNBUFFERED = "1"
$env:DASHBOARD_USER = $User
$env:DASHBOARD_PASSWORD_HASH = $PasswordHash
$env:DASHBOARD_USERS_FILE = Join-Path $DataDir "users.json"   # extra accounts (viewer / engineer / admin)
$env:DASHBOARD_BIND = $Bind
$env:DASHBOARD_PORT = "$Port"
Remove-Item Env:DASHBOARD_ALLOW_NO_AUTH -ErrorAction SilentlyContinue
$env:SITE_NAME = if ($SiteName) { $SiteName } else { "$env:COMPUTERNAME (local console)" }
# No passive sensor on a laptop: alerts come from a sensor/canary if you copy their logs here.
$env:DASHBOARD_ALERT_FILES = Join-Path $DataDir "alerts.jsonl"

$env:SCAN_ENABLED = "1"
$env:SCANNER_HOME = $Repo
$env:SCAN_OUTPUT_DIR = Join-Path $DataDir "scans"
$env:SCAN_CVE_CACHE = Join-Path $Root "cve_cache.json"
if ($Site) { $env:SITE_ID = $SiteId } else { Remove-Item Env:SITE_ID -ErrorAction SilentlyContinue }
if ($Inventory) {
    if (-not (Test-Path $Inventory)) { throw "Inventory file not found: $Inventory" }
    $env:SCAN_INVENTORY = (Resolve-Path $Inventory).Path
} else { Remove-Item Env:SCAN_INVENTORY -ErrorAction SilentlyContinue }

$env:ANALYST_EMBEDDED = "1"
$env:OLLAMA_URL = $OllamaUrl
$env:OLLAMA_MODEL = $aiModel
$env:OLLAMA_TIMEOUT = "300"
$env:ANALYST_ALERT_FILES = $env:DASHBOARD_ALERT_FILES
$env:ANALYST_OUTPUT = Join-Path $DataDir "analyst\incidents.jsonl"
$env:ANALYST_SCANS_DIR = $env:SCAN_OUTPUT_DIR
$env:ANALYST_REVIEWS = Join-Path $DataDir "analyst\reviews.jsonl"
$env:ANALYST_INVENTORY = if ($Inventory) { $env:SCAN_INVENTORY } else { "" }
$env:INCIDENTS_PATH = $env:ANALYST_OUTPUT
$env:REVIEWS_PATH = $env:ANALYST_REVIEWS
# Site notes and Helpful / Not right feedback: given to the AI with every review.
$env:ANALYST_MEMORY_DIR = Join-Path $DataDir "analyst"

# --- Start --------------------------------------------------------------------
$url = "http://${Bind}:$Port/#devices"
if ($Bind -eq "0.0.0.0") { $url = "http://localhost:$Port/#devices" }
Write-Step "ICS Security Console: $url  (user '$User')"
Write-Host "    Data: $DataDir"
Write-Host "    First time: open 'Scan network' and click 'Update now' to download the vulnerability database."
Write-Host "    Stop with Ctrl+C."
if (-not $NoBrowser) {
    Start-Job -ScriptBlock { param($u) Start-Sleep 3; Start-Process $u } -ArgumentList $url | Out-Null
}
& $Python (Join-Path $Repo "monitor\app.py")
