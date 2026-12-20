# Updates pinned 40-char `rev = "<sha>"` dependencies across sibling Credits (`XCR`) repositories
# to match the current `HEAD` commit SHA of `xcr-protocol` (fallback `xcr-immutable`), `xcr-core`,
# `xcr-ui` (legacy `xcr-client-shared`), `xcr-keys` (crate `xcr-operator-keys`; legacy repo name), and `xcr-console`.

$ErrorActionPreference = "Stop"
$CoreRoot = Split-Path -Parent $PSScriptRoot
$ParentRoot = Split-Path -Parent $CoreRoot

function Get-RepoHead([string]$Name) {
    $dir = Join-Path $ParentRoot $Name
    if (-not (Test-Path (Join-Path $dir ".git"))) { return $null }
    return (git -C $dir rev-parse HEAD).Trim()
}

function Get-PreferredHead([string]$Preferred, [string]$Fallback) {
    $sha = Get-RepoHead $Preferred
    if ($sha) { return $sha }
    return Get-RepoHead $Fallback
}

function Get-RepoManifests([string]$RepoDir) {
    $out = @()
    $rootToml = Join-Path $RepoDir "Cargo.toml"
    if (Test-Path $rootToml) { $out += (Get-Item -LiteralPath $rootToml) }
    foreach ($sub in @("crates", "tools", "src-tauri", "rust", "android", "ios", "android\crates", "ios\crates")) {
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

$ProtoSha = Get-PreferredHead "xcr-protocol" "xcr-immutable"
$CoreSha = Get-RepoHead "xcr-core"
$SharedSha = Get-PreferredHead "xcr-ui" "xcr-client-shared"
$KeysSha = Get-PreferredHead "xcr-keys" "xcr-operator-keys"
$ConsoleSha = Get-RepoHead "xcr-console"

$Revs = [ordered]@{
    "https://github.com/xcr-org/xcr-protocol.git"      = $ProtoSha
    "https://github.com/xcr-org/xcr-immutable.git"     = $ProtoSha
    "https://github.com/xcr-org/xcr-core.git"          = $CoreSha
    "https://github.com/xcr-org/xcr-client-shared.git" = $SharedSha
    "https://github.com/xcr-org/xcr-ui.git"            = $SharedSha
    "https://github.com/xcr-org/xcr-operator-keys.git" = $KeysSha
    "https://github.com/xcr-org/xcr-keys.git"          = $KeysSha
    "https://github.com/xcr-org/xcr-console.git"       = $ConsoleSha
}

$Repos = @(
    "xcr-core", "xcr-gateway", "xcr-operator-keys", "xcr-keys", "xcr-console",
    "xcr-client-shared", "xcr-ui", "xcr-desktop", "xcr-mobile",
    "xcr-web-wallet", "xcr-explorer", "xcr-tui", "xcr-tui-windows", "xcr-tui-linux"
)

if ($ProtoSha) {
    foreach ($revFileName in @("xcr-protocol.rev", "xcr-immutable.rev")) {
        $revFile = Join-Path $CoreRoot "contrib\repro\$revFileName"
        if (Test-Path $revFile) {
            $repoLabel = $revFileName.Replace(".rev", "")
            $revText = "# Pinned $repoLabel Git revision for reproducible builds and CI (ARCH-01 / ARCH-02).`n" +
                "# Must be a lowercase 40-hex commit SHA for every release tag (v*); HEAD is allowed only during`n" +
                "# local uncommitted development and is refused on release tags.`n" +
                "$ProtoSha`n"
            [System.IO.File]::WriteAllText($revFile, $revText)
        }
    }
}

foreach ($repo in $Repos) {
    $repoDir = Join-Path $ParentRoot $repo
    if (-not (Test-Path $repoDir)) { continue }
    $manifests = Get-RepoManifests $repoDir
    foreach ($m in $manifests) {
        $text = [System.IO.File]::ReadAllText($m.FullName)
        $orig = $text
        foreach ($kv in $Revs.GetEnumerator()) {
            if (-not $kv.Value) { continue }
            $escapedUrl = [regex]::Escape($kv.Key)
            $sha = $kv.Value
            # Match every inline dependency table `{ ... git = "<url>" ... }` and either update an
            # existing `rev`/`tag`/`branch` attribute or insert `, rev = "<sha>"` when absent.
            $tablePattern = '\{[^{}\r\n]*git\s*=\s*"' + $escapedUrl + '"[^{}\r\n]*\}'
            $text = [regex]::Replace($text, $tablePattern, {
                param($match)
                $table = $match.Value
                if ($table -match '\b(?:rev|tag|branch)\s*=\s*"[^"]*"') {
                    return [regex]::Replace($table, '\b(?:rev|tag|branch)\s*=\s*"[^"]*"', ('rev = "' + $sha + '"'))
                }
                return [regex]::Replace($table, '(git\s*=\s*"' + $escapedUrl + '")', ('${1}, rev = "' + $sha + '"'))
            })
        }
        if ($text -ne $orig) {
            [System.IO.File]::WriteAllText($m.FullName, $text)
            Write-Output "Pinned $($m.FullName)"
        }
    }
}
