[CmdletBinding()]
param([string]$Output)
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
if(!$Output){$Output=Join-Path $root 'bin\sgfg-ng.exe'}
$Output=[IO.Path]::GetFullPath($Output)
$null=New-Item -ItemType Directory -Path (Split-Path -Parent $Output) -Force
Push-Location $root
try {
    python -B build/bootstrap_omhy.py
    if($LASTEXITCODE){throw 'OMHY source validation failed'}
    Push-Location frontend
    try {
        bun install --frozen-lockfile
        if($LASTEXITCODE){throw 'Dependency installation failed'}
        bun run typecheck
        if($LASTEXITCODE){throw 'Vue type checks failed'}
        bun run build
        if($LASTEXITCODE){throw 'Vue build failed'}
    } finally {Pop-Location}
    $env:CGO_ENABLED='0'
    $env:GOOS='windows'
    $env:GOARCH='amd64'
    go -C build/desktopres run .
    if($LASTEXITCODE){throw 'Failed to generate Windows resources'}
    go build -trimpath -buildvcs=false -tags 'production,sgfg_tun_lab,sgfg_managed_desktop' -ldflags '-s -w -H windowsgui' -o $Output .
    if($LASTEXITCODE){throw 'Wails build failed'}
    Get-FileHash -LiteralPath $Output -Algorithm SHA256
} finally {Pop-Location}

