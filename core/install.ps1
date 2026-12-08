# Install unified xcr-console.exe (Wallet + Miner/Node tabs in one app) for the current user.
# Uses %LOCALAPPDATA%\Credits\bin (same user PATH & CREDITS_HOME). No elevation needed.

[CmdletBinding()]
param(
    [string]$Prefix = $(Join-Path $env:LOCALAPPDATA 'Credits\bin'),
    [switch]$StartNode,
    [switch]$SkipBuild,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$RepoRoot = $PSScriptRoot
$CreditsHome = Join-Path $env:LOCALAPPDATA 'Credits'
$TargetExe = Join-Path $Prefix 'xcr-console.exe'

if ($Uninstall) {
    if (Test-Path -LiteralPath $TargetExe) {
        & $TargetExe stop | Out-Null
        Remove-Item -LiteralPath $TargetExe -Force
        Write-Host "Removed $TargetExe."
    }
    return
}

if (-not $SkipBuild) {
    Push-Location -LiteralPath $RepoRoot
    try {
        & cargo build --release --bin xcr-console
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --bin xcr-console failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $Prefix)) {
    New-Item -ItemType Directory -Path $Prefix -Force | Out-Null
}

$BuiltExe = Join-Path $RepoRoot 'target\release\xcr-console.exe'
if (-not (Test-Path -LiteralPath $BuiltExe)) {
    throw "Missing release binary: $BuiltExe"
}
Copy-Item -LiteralPath $BuiltExe -Destination $TargetExe -Force

$envKey = Get-Item -LiteralPath 'HKCU:\Environment'
$opts = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$curPath = [string]$envKey.GetValue('Path', '', $opts)
$parts = $curPath.Split(';') | Where-Object { $_.Trim().Length -gt 0 }
$normTarget = [Environment]::ExpandEnvironmentVariables($Prefix).TrimEnd('\', '/')
$present = $false
foreach ($part in $parts) {
    if ([Environment]::ExpandEnvironmentVariables($part.Trim()).TrimEnd('\', '/') -eq $normTarget) {
        $present = $true
        break
    }
}
if (-not $present) {
    $newPath = if ([string]::IsNullOrWhiteSpace($curPath)) { $Prefix } else { $curPath.TrimEnd(';') + ';' + $Prefix }
    Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' -Value $newPath -Type ExpandString
}
if ([string]::IsNullOrWhiteSpace([string]$envKey.GetValue('CREDITS_HOME', '', $opts))) {
    Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'CREDITS_HOME' -Value $CreditsHome -Type String
}

Write-Host "Installed unified xcr-console.exe (Wallet + Miner/Node) to $Prefix."
if ($StartNode) {
    & $TargetExe start
}
