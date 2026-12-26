#!/bin/sh
# Build patched Bitcoin Core v32.1 (regtest only): the WOTS+ opcode,
# BIP 360 (P2MR) and BIP 347 (OP_CAT).
# Usage: core-patch/build.sh <workdir> [jobs]
# Deps (Ubuntu 24.04, as built): g++ cmake ninja-build ccache pkg-config
#   libboost-dev libevent-dev libsqlite3-dev libssl-dev
set -eu
WORK=${1:?workdir}; JOBS=${2:-2}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$WORK"; cd "$WORK"
[ -f bitcoin-32.1.tar.gz ] || curl -fL -C - -o bitcoin-32.1.tar.gz \
  https://bitcoincore.org/bin/bitcoin-core-32.1/bitcoin-32.1.tar.gz
# SHA-256 from bitcoincore.org SHA256SUMS (verify SHA256SUMS.asc yourself too)
echo "a5f2f61e32cf7f790641c9ec306a3c88ca7b5a556946956b1f35ffd7e27813f9  bitcoin-32.1.tar.gz" | sha256sum -c -
if [ ! -d src ]; then mkdir src; tar xzf bitcoin-32.1.tar.gz -C src --strip-components=1; fi
cd src
apply() { git apply "$HERE/$1" || patch -p1 < "$HERE/$1"; }
[ -f src/script/wots.cpp ] || apply 0001-wots-opcode.patch
grep -q SCRIPT_VERIFY_P2MR src/script/interpreter.h || apply 0002-p2mr-cat.patch
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF \
  -DENABLE_WALLET=ON -DBUILD_TESTS=OFF -DBUILD_BENCH=OFF \
  -DBUILD_FUZZ_BINARY=OFF -DWITH_ZMQ=OFF -DBUILD_TX=OFF -DBUILD_UTIL=OFF \
  -DENABLE_IPC=OFF -DWITH_USDT=OFF
ninja -C build -j"$JOBS" bitcoind bitcoin-cli
echo "built: $WORK/src/build/bin/bitcoind"
