# 不使用 param 块：透传 `--out` 等参数会被 PowerShell 当作 -Out 常见参数而报 ambiguous。
$Rest = $args

$root = Split-Path -Parent $PSScriptRoot

$py = $env:MORPHOOB_PYTHON
if (-not $py) {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) { $py = $cmd.Source }
    else {
        $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($pyLauncher) { $py = $pyLauncher.Source }
        else { throw "python not found; set MORPHOOB_PYTHON to the python executable" }
    }
}

$src = Join-Path $root "python\src"
if ($env:PYTHONPATH) {
    $env:PYTHONPATH = "$src$([IO.Path]::PathSeparator)$env:PYTHONPATH"
} else {
    $env:PYTHONPATH = $src
}
$tmpDir = Join-Path $root ".cache\tmp"
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
$env:TEMP = $tmpDir
$env:TMP = $tmpDir
if (-not $env:PYTHONDONTWRITEBYTECODE) { $env:PYTHONDONTWRITEBYTECODE = "1" }
if (-not $env:PYTHONUTF8) { $env:PYTHONUTF8 = "1" }
if (-not $env:PYTHONIOENCODING) { $env:PYTHONIOENCODING = "utf-8" }

& $py -m morphoob @Rest
exit $LASTEXITCODE
