# SPDX-License-Identifier: AGPL-3.0-only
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
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$CreditsHome = Join-Path $env:LOCALAPPDATA 'Credits'
$ResolvedPrefix = [System.IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Prefix)).TrimEnd('\', '/')
$TargetExe = Join-Path $ResolvedPrefix 'xcr-console.exe'
$StartMenuPrograms = [Environment]::GetFolderPath('Programs')
$StartMenuShortcut = if (-not [string]::IsNullOrWhiteSpace($StartMenuPrograms)) {
    Join-Path $StartMenuPrograms 'Credits Console.lnk'
} else {
    ''
}

function Set-StartMenuShortcut {
    param([string]$ExePath, [string]$ShortcutPath)
    if ([string]::IsNullOrWhiteSpace($ShortcutPath)) {
        return
    }
    $parent = Split-Path -Parent $ShortcutPath
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut($ShortcutPath)
    $lnk.TargetPath = $ExePath
    $lnk.Arguments = '--app'
    $lnk.WorkingDirectory = Split-Path -Parent $ExePath
    $lnk.WindowStyle = 7
    $lnk.Description = 'Credits (XCR) Console — Wallet & Miner'
    $lnk.Save()
}

function Broadcast-EnvironmentChange {
    if (-not ('XcrWin32.NativeMethods' -as [type])) {
        Add-Type -Namespace 'XcrWin32' -Name 'NativeMethods' -MemberDefinition @'
            [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            public static extern IntPtr SendMessageTimeoutW(
                IntPtr hWnd,
                uint Msg,
                UIntPtr wParam,
                string lParam,
                uint fuFlags,
                uint uTimeout,
                out UIntPtr lpdwResult
            );
'@
    }
    $hwndBroadcast = [IntPtr]0xffff
    $wmSettingChange = [uint32]0x001A
    $smtoAbortIfHung = [uint32]0x0002
    $result = [UIntPtr]::Zero
    [void][XcrWin32.NativeMethods]::SendMessageTimeoutW(
        $hwndBroadcast,
        $wmSettingChange,
        [UIntPtr]::Zero,
        'Environment',
        $smtoAbortIfHung,
        5000,
        [ref]$result
    )
}

function Stop-InstalledNode {
    param([string]$ExePath)
    if (Test-Path -LiteralPath $ExePath) {
        try {
            & $ExePath stop | Out-Null
        } catch {
            # Continue even if the node is already stopped.
        }
        $resolvedExe = [System.IO.Path]::GetFullPath($ExePath)
        for ($attempt = 0; $attempt -lt 60; $attempt++) {
            $running = @(Get-Process -Name 'xcr-console' -ErrorAction SilentlyContinue | Where-Object {
                try {
                    $_.Path -and ([System.IO.Path]::GetFullPath($_.Path).Equals($resolvedExe, [System.StringComparison]::OrdinalIgnoreCase))
                } catch {
                    $false
                }
            })
            if ($running.Count -eq 0) {
                break
            }
            Start-Sleep -Milliseconds 100
        }
    }
}

function Remove-PrefixFromUserPath {
    param([string]$NormPrefix)
    $envKey = Get-Item -LiteralPath 'HKCU:\Environment'
    $opts = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    $curPath = [string]$envKey.GetValue('Path', '', $opts)
    if ([string]::IsNullOrWhiteSpace($curPath)) {
        return $false
    }
    $parts = @($curPath.Split(';') | Where-Object { $_.Trim().Length -gt 0 })
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = $false
    foreach ($part in $parts) {
        $expanded = [Environment]::ExpandEnvironmentVariables($part.Trim())
        try {
            $normPart = [System.IO.Path]::GetFullPath($expanded).TrimEnd('\', '/')
        } catch {
            $normPart = $expanded.TrimEnd('\', '/')
        }
        if ($normPart.Equals($NormPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            $removed = $true
        } else {
            $kept.Add($part.Trim())
        }
    }
    if ($removed) {
        $newPath = ($kept -join ';')
        Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' -Value $newPath -Type ExpandString
    }
    return $removed
}

if ($Uninstall) {
    Stop-InstalledNode -ExePath $TargetExe
    if (-not [string]::IsNullOrWhiteSpace($StartMenuShortcut) -and (Test-Path -LiteralPath $StartMenuShortcut)) {
        Remove-Item -LiteralPath $StartMenuShortcut -Force -ErrorAction SilentlyContinue
        Write-Host "Removed Start Menu shortcut $StartMenuShortcut."
    }
    if (Test-Path -LiteralPath $TargetExe) {
        Remove-Item -LiteralPath $TargetExe -Force
        Write-Host "Removed $TargetExe."
    }
    if (Remove-PrefixFromUserPath -NormPrefix $ResolvedPrefix) {
        Broadcast-EnvironmentChange
        Write-Host "Removed $ResolvedPrefix from user PATH."
    }
    return
}

$TargetDir = if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
    Join-Path $RepoRoot 'target'
} else {
    $env:CARGO_TARGET_DIR
}
$BuiltExe = Join-Path $TargetDir 'release\xcr-console.exe'

if (-not $SkipBuild) {
    Push-Location -LiteralPath $RepoRoot
    try {
        & cargo build --release --locked -p xcr-console --bin xcr-console
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release --locked -p xcr-console --bin xcr-console failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $BuiltExe)) {
    throw "Missing release binary: $BuiltExe"
}

if (-not (Test-Path -LiteralPath $ResolvedPrefix)) {
    New-Item -ItemType Directory -Path $ResolvedPrefix -Force | Out-Null
}

Stop-InstalledNode -ExePath $TargetExe
$TempExe = "$TargetExe.new.$PID"
try {
    Copy-Item -LiteralPath $BuiltExe -Destination $TempExe -Force
    Move-Item -LiteralPath $TempExe -Destination $TargetExe -Force
} catch {
    if (Test-Path -LiteralPath $TempExe) {
        Remove-Item -LiteralPath $TempExe -Force -ErrorAction SilentlyContinue
    }
    throw
}

$envKey = Get-Item -LiteralPath 'HKCU:\Environment'
$opts = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$curPath = [string]$envKey.GetValue('Path', '', $opts)
$parts = @($curPath.Split(';') | Where-Object { $_.Trim().Length -gt 0 })
$present = $false
foreach ($part in $parts) {
    $expanded = [Environment]::ExpandEnvironmentVariables($part.Trim())
    try {
        $normPart = [System.IO.Path]::GetFullPath($expanded).TrimEnd('\', '/')
    } catch {
        $normPart = $expanded.TrimEnd('\', '/')
    }
    if ($normPart.Equals($ResolvedPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $present = $true
        break
    }
}
$envChanged = $false
if (-not $present) {
    $newPath = if ([string]::IsNullOrWhiteSpace($curPath)) { $ResolvedPrefix } else { $curPath.TrimEnd(';') + ';' + $ResolvedPrefix }
    Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'Path' -Value $newPath -Type ExpandString
    $envChanged = $true
}
if ([string]::IsNullOrWhiteSpace([string]$envKey.GetValue('CREDITS_HOME', '', $opts))) {
    Set-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'CREDITS_HOME' -Value $CreditsHome -Type String
    $envChanged = $true
}
if ($envChanged) {
    Broadcast-EnvironmentChange
}

try {
    Set-StartMenuShortcut -ExePath $TargetExe -ShortcutPath $StartMenuShortcut
    if (-not [string]::IsNullOrWhiteSpace($StartMenuShortcut)) {
        Write-Host "Created Start Menu shortcut: $StartMenuShortcut"
    }
} catch {
    Write-Warning "Could not create Start Menu shortcut: $_"
}

Write-Host "Installed unified xcr-console.exe (Wallet + Miner/Node) to $ResolvedPrefix."
if ($StartNode) {
    & $TargetExe start
}
