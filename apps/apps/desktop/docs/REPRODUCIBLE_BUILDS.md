# Reproducible builds of Credits Desktop

**Last updated:** 6 December 2026

Credits Desktop is built the way xcr-core is: in a locked environment that gives the same bytes
on any machine, checked by independent builders before the release keys sign anything. The
method, what is pinned and why, is in `stkeights/credits`
[`docs/REPRODUCIBLE_BUILDS.md`](https://github.com/stkeights/credits/blob/main/docs/REPRODUCIBLE_BUILDS.md).
This page lists what differs for the app.

## What is reproduced

`contrib/repro/build-inside.sh` builds, for a tag `desktop-X.Y.N`:

| File | What it is |
|---|---|
| `xcr-desktop-linux-x86_64` | the Linux app, published exactly as built |
| `xcr-desktop-windows-x86_64.exe` | the Windows app, before its Authenticode signature |
| `xcr-cli/linux-x86_64/xcr-cli`, `xcr-cli/windows-x86_64/xcr-cli.exe` | the command line tool each app carries inside it, from the xcr-core commit `Cargo.lock` names |
| `SHA256SUMS` | the SHA-256 of each file above: what builders sign |

The Windows app is built with MinGW (`x86_64-pc-windows-gnu`), cross-built on Linux, because the
MSVC toolchain can't be pinned. The signed `.exe` the release publishes is the reproduced one
plus a signature; `contrib/repro/strip-authenticode.py` removes the signature to compare them.
`contrib/repro/Dockerfile` is xcr-core's environment with the GUI headers the app builds against.
Crates are downloaded during the build and checked against the hashes in `Cargo.lock`.

## Build, sign, check

```sh
git clone https://github.com/stkeights/credits && cd xcr-desktop
git checkout desktop-0.5.204
contrib/repro/build.sh desktop-0.5.204          # needs Docker or Podman and about 20 GB
contrib/repro/attest.sh repro-desktop-0.5.204/dist/SHA256SUMS --tag desktop-0.5.204 \
    --key ~/.ssh/id_ed25519 --name <you>       # then a pull request to build-attestations
contrib/repro/check-builds.sh desktop-0.5.204 --release-files <folder with the downloads>
```

Builders are listed in `contrib/repro/builders/allowed_signers` here, and their signed results
go on the `build-attestations` branch of this repository, as `<tag>/<builder>/SHA256SUMS` and
`.sig`.

## How a release depends on it

- `contrib/repro/build.sh` and `contrib/repro/build-inside.sh` build the Linux and Windows apps
  and their bundled `xcr-cli` binaries deterministically in the locked container environment, and
  `contrib/repro/strip-authenticode.py` strips a Windows Authenticode signature back to the
  reproduced binary bytes. (Dedicated `.github/workflows/reproducible.yml` and
  `.github/workflows/release.yml` CI jobs are added before the first post-launch `desktop-X.Y.N`
  release is cut; today `.github/workflows/ci.yml` verifies the workspace and installer checks.)
- `scripts/publish-desktop-release.ps1` runs `Assert-ReproducedRelease`
  (`contrib/repro/Check-Builds.ps1`) before it signs the update manifest: a fault-tolerant quorum
  of `K(N) = min(3, floor((N + 1) / 2))` agreeing builders out of the `N` listed in
  `contrib/repro/builders/allowed_signers` (`-MinBuilders 0` auto default; see
  `stkeights/credits/docs/GOVERNANCE.md` §7) must have signed the same `SHA256SUMS`, and both apps
  must match it. `-EmergencySingleBuilder` lowers the floor to 1 for audited urgent hotfixes
  (still requiring at least one listed builder's byte-for-byte match), and `-IgnoreDissent`
  explicitly excludes a broken or compromised dissenting builder.
