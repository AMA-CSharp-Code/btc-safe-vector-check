#!/bin/sh
# Builds the pq-crystals reference ML-DSA-65 (DILITHIUM_MODE=3) with the verification shim.
set -e
cd "$(dirname "$0")"
D=third_party/dilithium/ref
mkdir -p build
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) OUT=build/pqcrystals_mldsa65.dll ;;
  *) OUT=build/pqcrystals_mldsa65.so; EXTRA="-fPIC -D__declspec(x)=" ;;
esac
gcc -O2 -shared $EXTRA -DDILITHIUM_MODE=3 -o "$OUT" native/pqc_shim.c \
  $D/sign.c $D/packing.c $D/polyvec.c $D/poly.c $D/ntt.c $D/reduce.c $D/rounding.c \
  $D/symmetric-shake.c $D/fips202.c
echo "built $OUT"
