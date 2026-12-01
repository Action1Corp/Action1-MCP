param([string]$Python, [string]$Directory, [switch]$NoConfigure)
$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
if ($Directory -or -not $root -or -not (Test-Path -LiteralPath (Join-Path $root 'scripts/install.py'))) {
    if (-not $Directory) { $Directory = Join-Path $env:LOCALAPPDATA 'Action1MCPSource' }
    $Directory = [IO.Path]::GetFullPath($Directory)
    if (Test-Path -LiteralPath $Directory) {
        throw "Source directory already exists: $Directory. Use its local installer or choose -Directory."
    }
    $stage = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage | Out-Null
    try {
        $archive = Join-Path $stage 'source.zip'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/Action1Corp/Action1-MCP/archive/refs/heads/main.zip' -OutFile $archive
        $expanded = Join-Path $stage 'source'
        Expand-Archive -LiteralPath $archive -DestinationPath $expanded
        $source = @(Get-ChildItem -LiteralPath $expanded -Directory)
        if ($source.Count -ne 1 -or -not (Test-Path -LiteralPath (Join-Path $source[0].FullName 'scripts/install.py'))) {
            throw 'Archive has no shared installer.'
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $Directory) -Force | Out-Null
        New-Item -ItemType Directory -Path $Directory | Out-Null
        Get-ChildItem -LiteralPath $source[0].FullName -Force | Copy-Item -Destination $Directory -Recurse -Force
        $root = $Directory
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}

$arguments = @((Join-Path $root 'scripts/install.py'))
if ($NoConfigure -or ([Environment]::GetCommandLineArgs() -contains '-NonInteractive')) {
    $arguments += '--no-configure'
}

if ($Python) {
    & $Python @arguments
} else {
    $version = (Get-Content -LiteralPath (Join-Path $root '.python-version') -Raw).Trim()
    & uv run --no-project --python "cpython-$version-windows-x86_64-none" python @arguments --uv
}
if ($LASTEXITCODE -ne 0) { throw "Action1 MCP installation failed (exit $LASTEXITCODE)." }
