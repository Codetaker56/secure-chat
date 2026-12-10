# Third-party work

- **Instrument Sans** (`web/sans.woff2`, `web/sans-italic.woff2`): Copyright 2022 The Instrument Sans Project Authors, SIL Open Font License 1.1, in [licenses/OFL-InstrumentSans.txt](licenses/OFL-InstrumentSans.txt).
- **Photo** (`web/forest.webp`): [Prey Lang Forest Aerial](https://commons.wikimedia.org/wiki/File:Prey_Lang_Forest_Aerial.jpg) by Prey Lang Community Network, [CC BY 2.5](https://creativecommons.org/licenses/by/2.5), resized and darkened.
- **Word list** (`web/words.js`): the BIP-39 English list from [@scure/bip39](https://github.com/paulmillr/scure-bip39), MIT, Copyright (c) 2022 Patricio Palladino, Paul Miller.
- **Rust crates** compiled into `web/crypto.wasm` or used to build it, as pinned in `crypto/Cargo.lock`. Full texts of the licences that ask for it are in `licenses/`:

  - (MIT OR Apache-2.0) AND Unicode-3.0: unicode-ident 1.0.27
  - Apache-2.0: matrix-pickle 0.2.3, matrix-pickle-derive 0.2.3, prost 0.14.6, prost-derive 0.14.6, vodozemac 0.12.0
  - Apache-2.0 OR MIT: base16ct 1.0.0, base64ct 1.8.3, chacha20poly1305 0.11.0, cmov 0.5.4, const-oid 0.10.3, ctutils 0.4.9, ed25519 3.0.0, equivalent 1.0.3, indexmap 2.14.2, phc 0.6.1, poly1305 0.9.1, serdect 0.4.3, signature 3.0.0, zeroize 1.9.2, zeroize_derive 1.5.0
  - BSD-3-Clause: curve25519-dalek 5.1.0, ed25519-dalek 3.0.0, subtle 2.6.1, x25519-dalek 3.0.0
  - MIT: bytes 1.12.2, winnow 1.0.5, zmij 1.0.23
  - MIT OR Apache-2.0: aead 0.6.1, aes 0.9.4, anyhow 1.0.105, argon2 0.6.0, arrayvec 0.7.9, base64 0.23.1, blake2 0.11.0, block-buffer 0.12.2, block-padding 0.4.2, cbc 0.2.1, cfg-if 1.0.5, chacha20 0.10.2, cipher 0.5.2, cpubits 0.1.1, cpufeatures 0.3.2, crypto-common 0.2.2, digest 0.11.3, either 1.19.0, getrandom 0.4.4, hashbrown 0.17.2, hkdf 0.13.0, hmac 0.13.0, hybrid-array 0.4.16, inout 0.2.6, itertools 0.15.0, itoa 1.0.19, libc 0.2.191, password-hash 0.6.1, proc-macro-crate 3.5.0, proc-macro2 1.0.107, quote 1.0.47, rand 0.10.5, rand_core 0.10.1, rustc_version 0.4.1, semver 1.0.28, serde 1.0.230, serde_bytes 0.11.19, serde_core 1.0.230, serde_derive 1.0.230, serde_json 1.0.157, sha2 0.11.3, syn 2.0.119, syn 3.0.10, thiserror 2.0.21, thiserror-impl 2.0.21, toml_datetime 1.1.3+spec-1.1.0, toml_edit 0.25.21+spec-1.1.0, toml_parser 1.1.7+spec-1.1.0, typenum 1.20.1, universal-hash 0.6.1
  - MIT OR Apache-2.0 OR BSD-1-Clause: fiat-crypto 0.3.0
  - MIT OR Apache-2.0 OR LGPL-2.1-or-later: r-efi 7.2.0
  - MIT/Apache-2.0: curve25519-dalek-derive 0.1.1, hpke 0.15.2
  - Unlicense OR MIT: memchr 2.8.4
