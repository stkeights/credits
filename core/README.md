# xcr-keys

Turns one phrase you remember into a Credits key.

The phrase is the only secret. The tool hashes it with SHA-512 and stretches those 64 bytes with Argon2id. Type the phrase. Typing the hash instead hashes it a second time and builds a different key. The hash does not make a short word harder to guess.

Typing the phrase again rebuilds the same key. There is no 24-word list to keep.

A single short word is refused, because it can be guessed. Use a phrase of at least four words, or one made-up word of 20 characters or more.

The seed carries the version mark `xcr-cli` expects, so that program accepts the file. The mark does not mean the seed came from the operating system. Anyone who knows the phrase can rebuild it.

## Build

Keep this directory beside `xcr-core` (that folder must be named `xcr-core`).

```
cargo build --release
```

## Launch key

```
xcr-keys launch-key
```

It prints one line:

```
Authentication key : <64 hex characters>
```

That line is the launch key. Copy it into `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX`.

```
xcr-keys launch-key --wallet E:\classical.wallet
```

`--wallet` writes that key's seed as a plain `XCRSEED1` file. A path that already exists is left as it is. The file is unencrypted and does not contain the phrase. Keep it offline, or delete it and rebuild it from the phrase. You can seal it afterwards with `xcr-cli encrypt-wallet`.

`--password-stdin` reads the phrase from one line, for a script. The phrase is never a command-line argument.

## A keyholder's key

Sam runs this once, from the same phrase as the launch key, and sends the line it prints:

```
xcr-keys enroll-key
```

```
Public key : <66 hex characters starting with 04>
```

That public key is a different key from the launch key. The keyholder turns the network off and runs:

```
xcr-keys authentication-key --public-key <those 66 hex characters> --wallet E:\holder.wallet
```

Pasting the launch key stops the command. Their own phrase plus that public key prints one line:

```
Authentication key : <66 hex characters starting with 04>
```

They send that line back. It is the authentication key that goes into the release key. `--wallet` writes their seed the same way as the launch key.
