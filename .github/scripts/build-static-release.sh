#!/bin/sh
set -eu

source_dir=$1
output_dir=$2
name=ssldump-linux-$(uname -m)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

apk add --no-cache build-base cmake ninja linux-headers python3 \
    openssl openssl-dev openssl-libs-static libpcap-dev \
    libnet-dev libnet-static json-c-dev

cmake -S "$source_dir" -B "$work/build" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_EXE_LINKER_FLAGS=-static \
    -DOPENSSL_USE_STATIC_LIBS=TRUE \
    -DPCAP_LIBRARY=/usr/lib/libpcap.a \
    -DLIBNET_LIBRARY=/usr/lib/libnet.a \
    -DJSONC_USE_STATIC=ON
cmake --build "$work/build"

elf=$(readelf -lW -dW "$work/build/ssldump")
if printf '%s\n' "$elf" | grep -Eq '[[:space:]]INTERP[[:space:]]|\(NEEDED\)'; then
    echo "ssldump has a dynamic loader or shared-library dependencies" >&2
    exit 1
fi

ctest --test-dir "$work/build" --output-on-failure --no-tests=error
cmake --install "$work/build" --prefix "$work/$name" --strip
install -m 644 "$source_dir/COPYRIGHT" "$work/$name/"
install -m 644 "$source_dir/.github/scripts/static-release-notices.txt" \
    "$work/$name/THIRD_PARTY_NOTICES"
tar -C "$work" -czf "$output_dir/$name.tar.gz" "$name"
