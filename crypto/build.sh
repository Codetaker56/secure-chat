#!/bin/sh
# Test, then build the browser file. Paths are remapped, so the same source gives the same file wherever it's built
# and nobody's username ends up in it. Needs: rustup target add wasm32-unknown-unknown
set -e
cd "$(dirname "$0")"
cargo test --release
native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
RUSTFLAGS="--cfg getrandom_backend=\"custom\" --remap-path-prefix=$(native "${CARGO_HOME:-$HOME/.cargo}/registry/src")=c --remap-path-prefix=$(native "$(cd .. && pwd)")=s" \
  cargo build --release --target wasm32-unknown-unknown
mkdir -p ../web
cp target/wasm32-unknown-unknown/release/secure_chat_crypto.wasm ../web/crypto.wasm
if grep -aq "$(basename "$HOME")" ../web/crypto.wasm; then echo "username leaked into crypto.wasm"; exit 1; fi
