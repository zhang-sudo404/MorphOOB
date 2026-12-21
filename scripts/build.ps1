param([switch]$Test)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

$go = $env:MORPHOOB_GO
if (-not $go) {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($cmd) { $go = $cmd.Source }
    elseif (Test-Path "C:\Program Files\Go\bin\go.exe") { $go = "C:\Program Files\Go\bin\go.exe" }
    else { throw "go not found; set MORPHOOB_GO to the go executable" }
}

# Keep build caches and temp dirs inside the repository (.cache/).
$cache = Join-Path $root ".cache"
$env:GOCACHE = Join-Path $cache "go-build"
$env:GOMODCACHE = Join-Path $cache "gomod"
$env:GOPATH = Join-Path $cache "gopath"
$env:GOTMPDIR = Join-Path $cache "tmp"
$env:TEMP = $env:GOTMPDIR
$env:TMP = $env:GOTMPDIR
New-Item -ItemType Directory -Force -Path $env:GOCACHE, $env:GOMODCACHE, $env:GOPATH, $env:GOTMPDIR, (Join-Path $root "go-core\bin") | Out-Null

Push-Location (Join-Path $root "go-core")
try {
    & $go build -o (Join-Path $root "go-core\bin\morphoobd.exe") ./cmd/morphoobd
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    if ($Test) {
        & $go test ./... -count=1
        if ($LASTEXITCODE -ne 0) { throw "go test failed" }
    }
}
finally {
    Pop-Location
}

Write-Host "built: $(Join-Path $root 'go-core\bin\morphoobd.exe')"
& (Join-Path $root "go-core\bin\morphoobd.exe") --version
