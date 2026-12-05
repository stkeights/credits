# xcr-keys

Turns one phrase you remember into the keys that run a Credits node and sign a release.

The phrase is the only secret. The tool hashes it with SHA-256 and stretches those 32 bytes with Argon2id. Type the phrase. Typing the hash instead hashes it a second time and builds different keys. The hash does not make a short word harder to guess. The tool then derives:

- an SSH Ed25519 public key, the tie you can write down or publish (the private key is not stored)
- a release-member key
- a classical release key
- a node identity
- a miner wallet
- a spending wallet

Typing the phrase again rebuilds the same keys. There is no 24-word list and no private SSH key file to keep.

A single short word is refused, because it can be guessed. Use a phrase of at least four words, or one made-up word of 20 characters or more.

The seeds carry the version mark `xcr-node` and `xcr-cli` expect, so those programs accept the files. The mark does not mean the seed came from the operating system. Anyone who knows the phrase can rebuild it.

## Build

Keep this directory beside `xcr-core` (that folder must be named `xcr-core`).

```
cargo build --release
```

## Show the public keys

```
xcr-keys
```

The quantum-safe key under **Release member** is what you give to `xcr-cli release-policy --members`. The signing pubkey under **Classical release key** is pinned only for the coordinator's phrase.

`--testnet` or `--devnet` prints the miner and spending addresses on that network. The files do not change with the network: the node applies the network when it loads them.

## Write the files those programs already open

```
xcr-keys --data-dir D:\node --release-wallet E:\release.wallet --classical-wallet E:\classical.wallet --spending-wallet D:\spending.wallet
```

`--data-dir` writes `node_identity.bin` and `miner.wallet`. The wallet flags write plain `XCRSEED1` files. A path that already exists is left as it is.

Each file is one key, unencrypted, and does not contain the phrase. A release wallet is the release key: keep it offline, or delete it and rebuild it from the phrase. You can seal it afterwards with `xcr-cli encrypt-wallet`.

Each person uses their own phrase. A keyholder hands over only their quantum-safe member key. The coordinator pins only the classical key from their own phrase.

`--password-stdin` reads the phrase from one line, for a script. The phrase is never a command-line argument.
