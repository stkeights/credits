# Enables (or with `-Disable`, removes) gitignored `.cargo/local-patch.toml` overrides across
# sibling Credits (`XCR`) repositories so local multi-repo builds use sibling checkouts offline
# while committed `Cargo.toml` manifests stay pinned to immutable `xcr-org` Git commit SHAs.

param(
    [switch]$Disable
)

$ErrorActionPreference = "Stop"
$CoreRoot = Split-Path -Parent $PSScriptRoot
$ParentRoot = Split-Path -Parent $CoreRoot

function Resolve-SiblingRepo([string]$Preferred, [string]$Fallback) {
    if (Test-Path (Join-Path $ParentRoot $Preferred)) { return $Preferred }
    return $Fallback
}

function Get-RepoManifests([string]$RepoDir) {
    $out = @()
    $rootToml = Join-Path $RepoDir "Cargo.toml"
    if (Test-Path $rootToml) { $out += (Get-Item -LiteralPath $rootToml) }
    foreach ($sub in @("crates", "tools", "src-tauri", "rust", "android", "ios")) {
        $subDir = Join-Path $RepoDir $sub
        if (-not (Test-Path $subDir)) { continue }
        $stack = New-Object System.Collections.Generic.Stack[string]
        $stack.Push($subDir)
        while ($stack.Count -gt 0) {
            $cur = $stack.Pop()
            $toml = Join-Path $cur "Cargo.toml"
            if (Test-Path $toml) { $out += (Get-Item -LiteralPath $toml) }
            foreach ($child in [System.IO.Directory]::GetDirectories($cur)) {
                $leaf = [System.IO.Path]::GetFileName($child)
                if ($leaf -in @("target", ".git", ".agent-targets", "node_modules", "dist", "pkg")) { continue }
                $stack.Push($child)
            }
        }
    }
    return $out
}

function Get-PackageEntries([string]$RepoName) {
    $repoDir = Join-Path $ParentRoot $RepoName
    if (-not (Test-Path $repoDir)) { return @() }
    $entries = @()
    foreach ($m in (Get-RepoManifests $repoDir)) {
        if ($m.DirectoryName -like "*\tools\*") { continue }
        $lines = [System.IO.File]::ReadAllLines($m.FullName)
        $inPkg = $false
        $pkgName = $null
        foreach ($line in $lines) {
            $t = $line.Trim()
            if ($t.StartsWith("[")) {
                $inPkg = ($t -eq "[package]")
                continue
            }
            if ($inPkg -and $t -match '^name\s*=\s*"([^"]+)"') {
                $pkgName = $Matches[1]
                break
            }
        }
        if ($pkgName) {
            $rel = $m.DirectoryName.Substring($repoDir.Length).TrimStart('\', '/').Replace('\', '/')
            $relPath = if ($rel) { "../$RepoName/$rel" } else { "../$RepoName" }
            $entries += "$pkgName = { path = `"$relPath`" }"
        }
    }
    return ($entries | Sort-Object -Unique)
}

function Build-PatchSection([string]$GitUrl, [string[]]$Lines) {
    if (-not $Lines -or $Lines.Count -eq 0) { return $null }
    return "[patch.`"$GitUrl`"]`n" + ($Lines -join "`n")
}

$ProtoRepo = Resolve-SiblingRepo "xcr-protocol" "xcr-immutable"
$ProtoEntries = Get-PackageEntries $ProtoRepo
if ($ProtoEntries.Count -eq 0) {
    $ProtoEntries = @(
        "xcr-primitives = { path = `"../$ProtoRepo/crates/primitives/xcr-primitives`" }",
        "xcr-codec = { path = `"../$ProtoRepo/crates/messages/xcr-codec`" }",
        "xcr-wire-protocol = { path = `"../$ProtoRepo/crates/messages/xcr-wire-protocol`" }",
        "xcr-csprng = { path = `"../$ProtoRepo/crates/sys/xcr-csprng`" }",
        "xcr-crypto = { path = `"../$ProtoRepo/crates/crypto/xcr-crypto`" }",
        "xcr-bulletproofs = { path = `"../$ProtoRepo/crates/proofs/xcr-bulletproofs`" }",
        "xcr-stark = { path = `"../$ProtoRepo/crates/proofs/xcr-stark`" }",
        "xcr-stark-circuits = { path = `"../$ProtoRepo/crates/proofs/xcr-stark-circuits`" }",
        "xcr-ponc = { path = `"../$ProtoRepo/crates/consensus/xcr-ponc`" }",
        "xcr-consensus = { path = `"../$ProtoRepo/crates/consensus/xcr-consensus`" }",
        "xcr-epoch-kernel = { path = `"../$ProtoRepo/crates/consensus/xcr-epoch-kernel`" }",
        "xcr-state = { path = `"../$ProtoRepo/crates/ledger/xcr-state`" }",
        "xcr-contracts = { path = `"../$ProtoRepo/crates/contracts/xcr-contracts`" }",
        "xcr-state-transition = { path = `"../$ProtoRepo/crates/contracts/xcr-state-transition`" }"
    )
}

$CoreEntries = @(
    'xcr-net-socket = { path = "../xcr-core/crates/xcr-net-socket" }',
    'xcr-p2p = { path = "../xcr-core/crates/xcr-p2p" }',
    'xcr-wal-store = { path = "../xcr-core/crates/xcr-wal-store" }',
    'xcr-release = { path = "../xcr-core/crates/xcr-release" }',
    'xcr-secrets = { path = "../xcr-core/crates/xcr-secrets" }',
    'xcr-durable-fs = { path = "../xcr-core/crates/xcr-durable-fs" }',
    'xcr-sdk = { path = "../xcr-core/crates/xcr-sdk" }',
    'xcr-gpu-sys = { path = "../xcr-core/crates/xcr-gpu-sys" }',
    'xcr-crypto-simd = { path = "../xcr-core/crates/xcr-crypto-simd" }',
    'xcr-node = { path = "../xcr-core/crates/xcr-node" }',
    'xcr-ledger-executor = { path = "../xcr-core/crates/xcr-ledger-executor" }',
    'xcr-self-update = { path = "../xcr-core/crates/xcr-self-update" }',
    'xcr-wallet = { path = "../xcr-core/crates/xcr-wallet" }',
    'xcr-cli = { path = "../xcr-core/crates/xcr-cli" }'
)

$SharedRepo = Resolve-SiblingRepo "xcr-ui" "xcr-client-shared"
$SharedEntries = Get-PackageEntries $SharedRepo
# Drop any leftover xcr-mobile entry if an old checkout still has that crate under xcr-ui.
$SharedEntries = @($SharedEntries | Where-Object { $_ -notmatch '^xcr-mobile\s*=' })
if ($SharedEntries.Count -eq 0) {
    $SharedEntries = @(
        "xcr-ui = { path = `"../$SharedRepo/crates/xcr-ui`" }",
        "xcr-multichain = { path = `"../$SharedRepo/crates/xcr-multichain`" }"
    )
}

$RepoKinds = [ordered]@{
    "xcr-core"          = @("proto")
    "xcr-gateway"       = @("proto", "core")
    "xcr-operator-keys" = @("proto", "core")
    "xcr-keys"          = @("proto", "core")
    "xcr-console"       = @("proto", "core")
    "xcr-client-shared" = @("proto", "core")
    "xcr-ui"            = @("proto", "core")
    "xcr-desktop"       = @("proto", "core", "shared")
    "xcr-mobile"        = @("proto", "core", "shared")
    "xcr-web-wallet"    = @("proto", "core", "shared")
    "xcr-explorer"      = @("proto", "core", "shared")
    "xcr-chain-review"  = @("proto", "core")
}

foreach ($entry in $RepoKinds.GetEnumerator()) {
    $repoDir = Join-Path $ParentRoot $entry.Key
    if (-not (Test-Path $repoDir)) { continue }
    $patchTargets = @(@{ Rel = ".cargo"; PathPrefix = "../" })
    if ($entry.Key -eq "xcr-mobile") {
        $patchTargets += @(
            @{ Rel = "android/.cargo"; PathPrefix = "../../" },
            @{ Rel = "ios/.cargo"; PathPrefix = "../../" }
        )
    }

    if ($Disable) {
        foreach ($t in $patchTargets) {
            $patchFile = [IO.Path]::Combine($repoDir, ($t.Rel -replace '/', [IO.Path]::DirectorySeparatorChar), "local-patch.toml")
            if (Test-Path $patchFile) {
                Remove-Item -LiteralPath $patchFile -Force
                Write-Output "Removed $patchFile"
            }
        }
        continue
    }
    if ($entry.Key -in @("xcr-chain-review")) { continue }

    $manifests = Get-RepoManifests $repoDir
    if ($manifests.Count -eq 0) { continue }
    $combinedText = ($manifests | ForEach-Object { [System.IO.File]::ReadAllText($_.FullName) }) -join "`n"

    $sections = @()
    foreach ($kind in $entry.Value) {
        switch ($kind) {
            "proto" {
                foreach ($url in @("https://github.com/xcr-org/xcr-protocol.git", "https://github.com/xcr-org/xcr-immutable.git")) {
                    if ($combinedText.Contains($url)) {
                        $sections += (Build-PatchSection $url $ProtoEntries)
                    }
                }
            }
            "core" {
                $url = "https://github.com/xcr-org/xcr-core.git"
                if ($combinedText.Contains($url)) {
                    $sections += (Build-PatchSection $url $CoreEntries)
                }
            }
            "shared" {
                foreach ($url in @("https://github.com/xcr-org/xcr-client-shared.git", "https://github.com/xcr-org/xcr-ui.git")) {
                    if ($combinedText.Contains($url)) {
                        $sections += (Build-PatchSection $url $SharedEntries)
                    }
                }
            }
        }
    }
    if ($sections.Count -eq 0) { continue }

    $header = "# Generated by xcr-core/scripts/enable-local-patch.ps1 (gitignored).`n`n"
    $rootBody = $header + ($sections -join "`n`n") + "`n"
    foreach ($t in $patchTargets) {
        $cargoDir = [IO.Path]::Combine($repoDir, ($t.Rel -replace '/', [IO.Path]::DirectorySeparatorChar))
        $patchFile = [IO.Path]::Combine($cargoDir, "local-patch.toml")
        if (-not (Test-Path $cargoDir)) {
            New-Item -ItemType Directory -Path $cargoDir | Out-Null
        }
        $body = $rootBody
        if ($t.PathPrefix -ne "../") {
            $body = $body -replace 'path = "\.\./', ("path = `"" + $t.PathPrefix)
        }
        [System.IO.File]::WriteAllText($patchFile, $body)
        Write-Output "Enabled $patchFile"
    }
}
