# Updates pinned 40-char `rev = "<sha>"` dependencies across sibling Credits (`XCR`) repositories
# to match the current `HEAD` commit SHA of `xcr-immutable`, `xcr-core`, `xcr-ui`, and `xcr-tui`.

$ErrorActionPreference = "Stop"
$CoreRoot = Split-Path -Parent $PSScriptRoot
$ParentRoot = Split-Path -Parent $CoreRoot

function Get-RepoHead([string]$Name) {
    $dir = Join-Path $ParentRoot $Name
    if (-not (Test-Path (Join-Path $dir ".git"))) { return $null }
    return (git -C $dir rev-parse HEAD).Trim()
}

$Revs = @{
    "https://github.com/xcr-org/xcr-immutable.git" = Get-RepoHead "xcr-immutable"
    "https://github.com/xcr-org/xcr-core.git"      = Get-RepoHead "xcr-core"
    "https://github.com/xcr-org/xcr-ui.git"        = Get-RepoHead "xcr-ui"
    "https://github.com/xcr-org/xcr-tui.git"       = Get-RepoHead "xcr-tui"
}

$Repos = @(
    "xcr-core", "xcr-gateway", "xcr-keys", "xcr-tui", "xcr-tui-linux",
    "xcr-tui-windows", "xcr-ui", "xcr-desktop", "xcr-android", "xcr-ios", "xcr-chain-review"
)

$ImmSha = $Revs["https://github.com/xcr-org/xcr-immutable.git"]
$ImmRevFile = Join-Path $CoreRoot "contrib\repro\xcr-immutable.rev"
if ($ImmSha -and (Test-Path $ImmRevFile)) {
    $revText = "# Pinned xcr-immutable Git revision for reproducible builds and CI (ARCH-01 / ARCH-02).`n" +
        "# Must be a lowercase 40-hex commit SHA for every release tag (v*); HEAD is allowed only during`n" +
        "# local uncommitted development and is refused on release tags.`n" +
        "$ImmSha`n"
    [System.IO.File]::WriteAllText($ImmRevFile, $revText)
}

foreach ($repo in $Repos) {
    $repoDir = Join-Path $ParentRoot $repo
    if (-not (Test-Path $repoDir)) { continue }
    $manifests = @(Get-ChildItem -Path $repoDir -Filter "Cargo.toml" -File)
    foreach ($sub in @("crates", "tools")) {
        $subDir = Join-Path $repoDir $sub
        if (Test-Path $subDir) {
            $manifests += Get-ChildItem -Path $subDir -Filter "Cargo.toml" -Recurse -File
        }
    }
    foreach ($m in $manifests) {
        $text = [System.IO.File]::ReadAllText($m.FullName)
        $orig = $text
        foreach ($kv in $Revs.GetEnumerator()) {
            if (-not $kv.Value) { continue }
            $escapedUrl = [regex]::Escape($kv.Key)
            $pattern = '(git\s*=\s*"' + $escapedUrl + '"\s*,\s*)(?:tag|rev)\s*=\s*"[^"]+"'
            $replacement = '${1}rev = "' + $kv.Value + '"'
            $text = [regex]::Replace($text, $pattern, $replacement)
        }
        if ($text -ne $orig) {
            [System.IO.File]::WriteAllText($m.FullName, $text)
            Write-Output "Pinned $($m.FullName)"
        }
    }
}
