# Contributing to xcr-mobile

Thank you for your interest in Credits. This directory (`apps/apps/mobile/` in [`stkeights/credits`](https://github.com/stkeights/credits)) holds the mobile engine, Android, and iOS workspaces. Bug reports, reviews and pull requests are welcome.

**Security issues:** please don't open a public issue or pull request. Report them privately through [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new); the process is in [GOVERNANCE.md](../../../docs/GOVERNANCE.md) §9.

## How changes are made

The whole Credits project follows one process, written down in [docs/GOVERNANCE.md](../../../docs/GOVERNANCE.md). For this directory, in short:

- **Work in a fork and open a pull request against `main`.** Sign every commit (`git config commit.gpgsign true`, with a GPG or SSH signing key added to your GitHub account). Pull requests use regular merge commits (`--no-ff`); do not squash merge.
- **Review.** A pull request needs green checks and two maintainer approvals ([.github/CODEOWNERS](.github/CODEOWNERS)). These rules are written down but not enforced on GitHub yet.
- **Run the checks** before you push. The README's build and develop sections list them.
- **Branches.** Releases are cut on `release/X.Y` branches (for example `release/0.5`) and tried against the practice network before they ship. Fixes land on `main` first and are copied to the release branch with `git cherry-pick -x`.
- **This is a Tier 1 client** ([UPGRADES.md](../../../docs/UPGRADES.md) §10): its changes need no network coordination. A change that needs a new consensus rule or message format belongs in `stkeights/credits-protocol` or `core/`, and starts as an improvement proposal in [docs/proposals/](../../../docs/proposals/).

## Commit authorship

All commits must be authored and committed under a human maintainer's identity using Conventional Commits. Do not append AI `Co-Authored-By:` trailers or tool-attribution footers.

```sh
git config user.name  "Your Name"
git config user.email "<id>+<login>@users.noreply.github.com"   # your GitHub noreply address
```

## Licence of your contribution

By opening a pull request or otherwise contributing, you agree that your contribution is licensed under the [GNU Affero General Public License, Version 3.0](LICENSE) (`AGPL-3.0-only`, with Section 7 Additional Permission) in accordance with Section 5 of that licence, without additional terms.
