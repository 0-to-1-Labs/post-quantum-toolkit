#!/bin/sh
# Runs a command in the pinned Rust container, with the repository mounted.
# Use it while the host has no Rust toolchain: tools/cargo.sh cargo test
# Caches live in Docker volumes (dk-cargo-registry, dk-cargo-target, dk-rustup).
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=/dev/null
. "$root/images/_shared/versions.env"
exec docker run --rm \
    -v "$root":/work -w /work \
    -v dk-cargo-registry:/usr/local/cargo/registry \
    -v dk-cargo-target:/work/target \
    -v dk-rustup:/usr/local/rustup \
    -e CARGO_TERM_COLOR=never \
    "$RUST_IMAGE" "$@"
