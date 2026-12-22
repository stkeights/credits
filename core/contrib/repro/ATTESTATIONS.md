# Build attestations

Independent builders' signed results for each release of xcr-core
(docs/REPRODUCIBLE_BUILDS.md on `main`):

    <tag>/<builder>/SHA256SUMS       what contrib/repro/build.sh produced for <tag>
    <tag>/<builder>/SHA256SUMS.sig   ssh-keygen -Y sign, namespace "xcr-build"

Only builders listed in `contrib/repro/builders/allowed_signers` on `main` count.
Add your build with `contrib/repro/attest.sh` and a pull request to the `build-attestations` branch.
`contrib/repro/check-builds.sh <tag>` (with optional `--product core|console` and
`--ignore-dissent <builder>` to explicitly exclude a compromised/broken builder from
blocking quorum) checks them using a fault-tolerant quorum
`K(N) = min(3, (N + 1) / 2)` over the `N` listed builders in `allowed_signers`
(`1->1`, `2->1`, `3->2`, `4->2`, `5+->3`), so solo launch works cleanly and
releases never deadlock if a volunteer builder is offline.
