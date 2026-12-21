param(
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

$go = $env:MORPHOOB_GO
if (-not $go) {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { $go = $cmd.Source }
    elseif (Test-Path "C:\Program Files\Go\bin\go.exe") { $go = "C:\Program Files\Go\bin\go.exe" }
    else { throw "go not found; set MORPHOOB_GO to the go executable" }
}

# Keep every cache and temp dir on E: (no C: writes).
$cache = Join-Path $root ".cache"
$env:GOCACHE = Join-Path $cache "go-build"
$env:GOMODCACHE = Join-Path $cache "gomod"
$env:GOPATH = Join-Path $cache "gopath"
$env:GOTMPDIR = Join-Path $cache "tmp"
$env:TEMP = $env:GOTMPDIR
$env:TMP = $env:GOTMPDIR
$binDir = Join-Path $root "go-core\bin"
New-Item -ItemType Directory -Force -Path $env:GOCACHE, $env:GOMODCACHE, $env:GOPATH, $env:GOTMPDIR, $binDir | Out-Null

$outPath = Join-Path $binDir "morphoobd-linux-$Arch"

$prevCgo = $env:CGO_ENABLED
$prevOs = $env:GOOS
$prevArch = $env:GOARCH
try {
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = $Arch
    Push-Location (Join-Path $root "go-core")
    try {
        & $go build -trimpath -ldflags "-s -w" -o $outPath ./cmd/morphoobd
        if ($LASTEXITCODE -ne 0) { throw "go build for linux/$Arch failed" }
    }
    finally {
        Pop-Location
    }
}
finally {
    $env:CGO_ENABLED = $prevCgo
    $env:GOOS = $prevOs
    $env:GOARCH = $prevArch
}

$item = Get-Item $outPath
Write-Host "built: $($item.FullName) ($([math]::Round($item.Length / 1MB, 2)) MB)"
