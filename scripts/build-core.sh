#!/bin/sh
# Xcode 在链接 App 之前调用。编出 core/target/release/libmypassword_core.a。
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1090
    . "$HOME/.cargo/env"
fi
export PKG_CONFIG_PATH="/opt/homebrew/lib/pkgconfig:/usr/local/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
ver=$(pkg-config --modversion libsodium)
major=${ver%%.*}
rest=${ver#*.}
minor=${rest%%.*}
if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -lt 0 ]; }; then
    echo "需要 libsodium >= 1.0.19，当前是 $ver" >&2
    exit 1
fi
# 1.0.19 起才有 HKDF-SHA-256。上面的比较在 1.0.x 上还要看补丁号。
patch=${ver##*.}
if [ "$major" -eq 1 ] && [ "$minor" -eq 0 ] && [ "$patch" -lt 19 ]; then
    echo "需要 libsodium >= 1.0.19，当前是 $ver" >&2
    exit 1
fi
exec cargo build --release --manifest-path "$root/core/Cargo.toml"
