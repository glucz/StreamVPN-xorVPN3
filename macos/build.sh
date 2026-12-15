#!/bin/bash
# Builds the OpenVPN engine for the StreamVPN for Mac packet tunnel (the
# direct-download build; the Mac App Store build is IKEv2-only and has no engine).
#
# Output, universal (arm64 + x86_64), macOS 13+:
#   out/lib/libStreamVPNEngine.a   OpenVPN 3 client API + StreamVPN's XOR
#                                  scramble patch + Tunnel/Engine/SVPNEngine.mm + lz4
#   out/lib/libssl.a, libcrypto.a  OpenSSL 3 (LTS)
#   out/include/SVPNEngine.h       the Objective-C interface Swift sees
#   out/bin/engine-smoke           a command-line check (EngineSmoke/)
#
# Every download is pinned by version and SHA-256. Sources unpack into src/
# and the result goes to out/; both are gitignored. Re-running is cheap: a
# step is skipped when its output exists. `./build.sh clean` starts over.
#
# OpenVPN 3 is downloaded at the same commit as ../openvpn3 and gets the same
# scramble patch (../patches/openvpn3-xor-scramble.patch). The Windows-only
# TAP adapter patch is not applied.
#
# Licence: AGPL-3.0-only (OpenVPN 3 under AGPLv3 plus the AGPL scramble
# patch); see ../LICENSE. This repository is the corresponding source.

set -euo pipefail
cd "$(dirname "$0")"
HERE="$PWD"
SRC="$HERE/src"
OUT="$HERE/out"
MIN_MACOS=13.0
ARCHS=(arm64 x86_64)
JOBS=$(sysctl -n hw.ncpu)

if [[ "${1:-}" == "clean" ]]; then rm -rf "$SRC" "$OUT"; echo "cleaned"; exit 0; fi

export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
SDK="$(xcrun --sdk macosx --show-sdk-path)"
CC="$(xcrun --sdk macosx -f clang)"
CXX="$(xcrun --sdk macosx -f clang++)"

# name|url|sha256|directory inside the archive
OPENVPN3_COMMIT=2c889afab7b03a0fb14821621b6c2fdae92c744f
DEPS=(
  "openvpn3|https://github.com/OpenVPN/openvpn3/archive/$OPENVPN3_COMMIT.tar.gz|1b6940fa4815553a133673b56103a6a0020ac58e741b733aa9b5ad0afd65a8ad|openvpn3-$OPENVPN3_COMMIT"
  "asio|https://github.com/chriskohlhoff/asio/archive/refs/tags/asio-1-32-0.tar.gz|f1b94b80eeb00bb63a3c8cef5047d4e409df4d8a3fe502305976965827d95672|asio-asio-1-32-0"
  "fmt|https://github.com/fmtlib/fmt/archive/refs/tags/12.1.0.tar.gz|ea7de4299689e12b6dddd392f9896f08fb0777ac7168897a244a6d6085043fea|fmt-12.1.0"
  "lz4|https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz|537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b|lz4-1.10.0"
  "xxhash|https://github.com/Cyan4973/xxHash/archive/refs/tags/v0.8.3.tar.gz|aae608dfe8213dfd05d909a57718ef82f30722c392344583d3f39050c7f29a80|xxHash-0.8.3"
  "openssl|https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz|809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03|openssl-3.5.10"
)

step() { printf '\n==> %s\n' "$*"; }

fetch() {
  local name url sha dir
  IFS='|' read -r name url sha dir <<<"$1"
  [[ -d "$SRC/$name" ]] && return
  step "fetch $name"
  mkdir -p "$SRC/.dl"
  local tgz="$SRC/.dl/$name.tar.gz"
  curl -fsSL -o "$tgz" "$url"
  local got; got="$(shasum -a 256 "$tgz" | cut -d' ' -f1)"
  if [[ "$got" != "$sha" ]]; then
    echo "checksum mismatch for $name: expected $sha, got $got" >&2; exit 1
  fi
  tar xzf "$tgz" -C "$SRC"
  mv "$SRC/$dir" "$SRC/$name"
}

mkdir -p "$SRC" "$OUT/lib" "$OUT/include" "$OUT/bin"
for d in "${DEPS[@]}"; do fetch "$d"; done

# --- StreamVPN scramble patch ------------------------------------------------
if [[ ! -f "$SRC/openvpn3/.streamvpn-patched" ]]; then
  step "apply StreamVPN patches to OpenVPN 3"
  for p in "$HERE"/../patches/openvpn3-xor-scramble.patch; do
    patch -d "$SRC/openvpn3" -p1 --forward --quiet < "$p"
    echo "applied $(basename "$p")"
  done
  touch "$SRC/openvpn3/.streamvpn-patched"
fi

# --- OpenSSL 3, static, one build per architecture, then lipo ----------------
if [[ ! -f "$OUT/lib/libcrypto.a" ]]; then
  for arch in "${ARCHS[@]}"; do
    pfx="$SRC/build-openssl-$arch"
    [[ -f "$pfx/lib/libcrypto.a" ]] && continue
    step "OpenSSL for $arch"
    rm -rf "$SRC/openssl-$arch" && cp -R "$SRC/openssl" "$SRC/openssl-$arch"
    (
      cd "$SRC/openssl-$arch"
      CC="$CC" ./Configure "darwin64-$arch-cc" no-shared no-tests no-apps no-docs \
        no-engine no-dso no-legacy no-module \
        --prefix="$pfx" --libdir=lib -mmacosx-version-min=$MIN_MACOS -isysroot "$SDK" >/dev/null
      make -j"$JOBS" build_libs >/dev/null
      make install_dev >/dev/null
    )
  done
  step "OpenSSL universal"
  for lib in libssl libcrypto; do
    lipo -create "$SRC/build-openssl-arm64/lib/$lib.a" "$SRC/build-openssl-x86_64/lib/$lib.a" -output "$OUT/lib/$lib.a"
  done
fi

# --- the engine: OpenVPN 3 client API (+ data_epoch.cpp) + SVPNEngine + lz4 ---------------------
DEFINES=(
  -DASIO_STANDALONE -DUSE_ASIO -DHAVE_LZ4 -DUSE_OPENSSL -DUSE_TUN_BUILDER
  -DOPENVPN_CORE_API_VISIBILITY_HIDDEN -DFMT_HEADER_ONLY
  -DASIO_NO_DEPRECATED -DNDEBUG
)
INCLUDES=(
  -I"$SRC/openvpn3" -I"$SRC/openvpn3/client" -I"$SRC/asio/asio/include"
  -I"$SRC/fmt/include" -I"$SRC/lz4/lib" -I"$SRC/xxhash"
  -I"$HERE/Tunnel/Engine"
)
ENGINE_SRC="$HERE/Tunnel/Engine/SVPNEngine.mm"
ENGINE_LIB="$OUT/lib/libStreamVPNEngine.a"

if [[ ! -f "$ENGINE_LIB" || "$ENGINE_SRC" -nt "$ENGINE_LIB" || "$HERE/Tunnel/Engine/SVPNEngine.h" -nt "$ENGINE_LIB" ]]; then
  thin=()
  for arch in "${ARCHS[@]}"; do
    step "engine for $arch"
    obj="$SRC/obj-$arch"; mkdir -p "$obj"
    common=(-arch "$arch" -isysroot "$SDK" -mmacosx-version-min=$MIN_MACOS -O2 -g -fvisibility=hidden)
    "$CXX" "${common[@]}" -I"$SRC/build-openssl-$arch/include" -std=c++20 -fobjc-arc -fno-objc-arc-exceptions -Wno-deprecated-declarations \
      "${DEFINES[@]}" "${INCLUDES[@]}" -c "$ENGINE_SRC" -o "$obj/SVPNEngine.o"
    "$CXX" "${common[@]}" -I"$SRC/build-openssl-$arch/include" -std=c++20 -Wno-deprecated-declarations \
      "${DEFINES[@]}" "${INCLUDES[@]}" -c "$SRC/openvpn3/openvpn/crypto/data_epoch.cpp" -o "$obj/data_epoch.o"
    "$CC" "${common[@]}" -c "$SRC/lz4/lib/lz4.c" -o "$obj/lz4.o"
    libtool -static -o "$obj/libStreamVPNEngine.a" "$obj/SVPNEngine.o" "$obj/data_epoch.o" "$obj/lz4.o" 2>/dev/null
    thin+=("$obj/libStreamVPNEngine.a")
  done
  lipo -create "${thin[@]}" -output "$ENGINE_LIB"
fi
cp "$HERE/Tunnel/Engine/SVPNEngine.h" "$OUT/include/"

# --- engine-smoke: connect with a profile, push a DNS query through ----------
SMOKE_SRC="$HERE/EngineSmoke/main.m"
if [[ -f "$SMOKE_SRC" && ( ! -f "$OUT/bin/engine-smoke" || "$SMOKE_SRC" -nt "$OUT/bin/engine-smoke" || "$ENGINE_LIB" -nt "$OUT/bin/engine-smoke" ) ]]; then
  step "engine-smoke"
  "$CC" -arch arm64 -arch x86_64 -isysroot "$SDK" -mmacosx-version-min=$MIN_MACOS -O1 -g -fobjc-arc \
    -I"$OUT/include" "$SMOKE_SRC" \
    "$ENGINE_LIB" "$OUT/lib/libssl.a" "$OUT/lib/libcrypto.a" \
    -lc++ -framework Foundation -framework CoreFoundation -framework SystemConfiguration \
    -framework IOKit -framework CoreServices -framework Security \
    -o "$OUT/bin/engine-smoke"
fi

step "done"
lipo -info "$ENGINE_LIB" "$OUT/lib/libssl.a" "$OUT/lib/libcrypto.a"
