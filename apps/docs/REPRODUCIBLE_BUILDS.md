# Reproducible builds of Credits Desktop

**Last updated:** 4 December 2026

Credits Desktop is built the way xcr-core is: in a locked environment that gives the same bytes
on any machine, checked by independent builders before the release keys sign anything. The
method, what is pinned and why, is in xcr-core
[`docs/REPRODUCIBLE_BUILDS.md`](https://github.com/xcr-org/xcr-core/blob/main/docs/REPRODUCIBLE_BUILDS.md).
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
git clone https://github.com/xcr-org/xcr-desktop && cd xcr-desktop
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

- `.github/workflows/reproducible.yml` builds the app twice on separate runners with different
  paths, users and job counts, fails on any byte that differs, starts both apps, and checks that
  removing a real Authenticode signature gives back the built Windows app.
- `.github/workflows/release.yml` builds the tag in the locked environment, checks that each app
  installs the `xcr-cli` it carries, signs the Windows app, and checks that the signed file is the
  reproduced build plus a signature.
- `scripts/publish-desktop-release.ps1` runs `Assert-ReproducedRelease`
  (`contrib/repro/Check-Builds.ps1`) before it signs the update manifest: at least three listed
  builders must have signed the same `SHA256SUMS`, and both apps must match it. `-MinBuilders`
  can ask for fewer before Mainnet launch, with a warning; xcr-core `docs/GOVERNANCE.md` §7
  requires three for every release.
