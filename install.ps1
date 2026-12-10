# One-line static binary installer for hookwall (Windows x86_64)
param(
    [string]$Version = "latest",
    [string]$InstallDir = "$env:LOCALAPPDATA\hookwall\bin"
)

$ErrorActionPreference = "Stop"
$Repo = "joey-zhou/hookwall"
$Target = "x86_64-pc-windows-msvc"
$Archive = "hookwall-$Target.zip"

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path $env:TEMP ("hookwall-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    Write-Host "[hookwall] Downloading $Archive..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -TimeoutSec 60

    try {
        $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
        Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -TimeoutSec 30
        $Line = Get-Content $ChecksumsPath | Where-Object { $_ -match "\s+$Archive$" } | Select-Object -First 1
        if ($Line) {
            $Expected = ($Line -split '\s+')[0].ToLower()
            $Actual = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash.ToLower()
            if ($Actual -ne $Expected) {
                throw "SHA-256 checksum mismatch for $Archive"
            }
        }
    } catch {
        if ($_.Exception.Message -like "*checksum mismatch*") { throw }
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force
    $BinPath = Join-Path $InstallDir "hookwall.exe"
    Write-Host "[hookwall] Installed to $BinPath"
    & $BinPath version

    if (-not (($env:Path -split ';') -contains $InstallDir)) {
        Write-Host "[hookwall] Add to your user PATH: `$env:Path = `"$InstallDir;`$env:Path`""
    }
    Write-Host "[hookwall] Run 'hookwall init' to auto-detect coding agents and attach hooks."
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
