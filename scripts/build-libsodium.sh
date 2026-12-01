#!/bin/sh
# 把 libsodium 1.0.22 装到本机。1.0.18 没有 HKDF-SHA-256，不能用来编这个核心。
set -eu
ver=1.0.22
url="https://github.com/jedisct1/libsodium/releases/download/${ver}-RELEASE/libsodium-${ver}.tar.gz"
sum=adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349
src="${TMPDIR:-/tmp}/libsodium-${ver}.tar.gz"
curl -fsSL -o "$src" "$url"
got=$(openssl dgst -sha256 "$src" | awk '{print $NF}')
if [ "$got" != "$sum" ]; then
    echo "libsodium 校验和不符" >&2
    exit 1
fi
tar -xzf "$src" -C "${TMPDIR:-/tmp}"
cd "${TMPDIR:-/tmp}/libsodium-${ver}"
./configure --prefix="${PREFIX:-/usr/local}"
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
make install
