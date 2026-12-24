param(
    [ValidateSet("debug", "release", "all")]
    [string]$Profile = "debug",
    [string]$Version = "2.2.2-A"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$url = "https://reqrypt.org/download/WinDivert-$Version.zip"
$tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("quietbox-windivert-" + [System.Guid]::NewGuid().ToString("N"))
$zipPath = Join-Path $tempDir "WinDivert.zip"

New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
try {
    Write-Host "Downloading $url ..."
    Invoke-WebRequest -Uri $url -OutFile $zipPath
    Expand-Archive -Path $zipPath -DestinationPath $tempDir -Force

    $archDir = Get-ChildItem -Path $tempDir -Recurse -Directory -Filter "x64" | Select-Object -First 1
    if (-not $archDir) {
        throw "Could not find x64 directory inside WinDivert-$Version.zip"
    }

    $targets = if ($Profile -eq "all") { @("debug", "release") } else { @($Profile) }
    foreach ($t in $targets) {
        $dest = Join-Path $repoRoot "target\$t"
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        Copy-Item (Join-Path $archDir.FullName "WinDivert.dll") $dest -Force
        Copy-Item (Join-Path $archDir.FullName "WinDivert64.sys") $dest -Force
        Write-Host "Copied WinDivert.dll and WinDivert64.sys to $dest"
    }
} finally {
    Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
}
