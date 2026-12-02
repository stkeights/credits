# Credits Apps (`xcr-ui`, `xcr-desktop`, `xcr-mobile`)

Official native **Credits Desktop** (Windows, macOS, Linux with embedded 1-click background node), **Credits Mobile** (Android & iOS), and the shared **Credits Design System (`xcr-ui`)** in `egui` + `wgpu`.

## Related Repositories

- **Core Protocol, Node, CLI & SDK:** [xcr-org/xcr-credits](https://github.com/xcr-org/xcr-credits)
- **Merchant Gateway & Atomic Swaps:** [xcr-org/xcr-gateway](https://github.com/xcr-org/xcr-gateway)
- **Websites & Brand (`xcr-credits.com`, `.org`, `.dev`, `.net`):** [xcr-org/xcr-web](https://github.com/xcr-org/xcr-web)

## Build & Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Licensed under `AGPL-3.0-or-later`, with the Official App Store exception documented in [LICENSING.md](LICENSING.md).
