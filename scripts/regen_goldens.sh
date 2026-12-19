#!/usr/bin/env bash
# Rebuild the C reference from the UPSTREAM libtiff 4.7.0 tarball and verify the differential
# from first principles:
#   1. download tiff-4.7.0.tar.gz (or use $TIFF_TARBALL), pin sha256
#   2. cref/assemble.py slices the VERBATIM decoder bodies (PackBits / Thunder / NeXT and the
#      LZW decoder) from tif_packbits.c / tif_thunder.c / tif_next.c / tif_lzw.c and stitches
#      them with cref/_prelude.c (the minimal TIFF shim) and cref/_driver.c (dispatching driver)
#   3. compile, run over tests/vectors/tiff_inputs.txt, byte-compare against the Rust
#      differential_driver and the checked-in golden.
#   4. generate the widened envelope (scripts/gen_wide_vectors.py), check its sha256, and do the
#      same byte-compare against tests/vectors/tiff_wide_golden.txt, plus the round-trip check
#      of every well-formed stream in it.
# Exits nonzero on any mismatch.
set -euo pipefail
cd "$(dirname "$0")/.."

SHA=67160e3457365ab96c5b3286a0903aa6e78bdc44c4bc737d2e486bcecb6ba976
URL=https://download.osgeo.org/libtiff/tiff-4.7.0.tar.gz
BUILD=cref/_build
CC="${CC:-clang}"
mkdir -p "$BUILD"

TARBALL="${TIFF_TARBALL:-$BUILD/tiff-4.7.0.tar.gz}"
if [ ! -f "$TARBALL" ]; then
  echo "== downloading $URL"
  curl -sSL -o "$TARBALL" "$URL"
fi
echo "$SHA  $TARBALL" | sha256sum -c -

cp "$TARBALL" "$BUILD/_tiff.tgz"
tar xzf "$BUILD/_tiff.tgz" -C "$BUILD"
UP="$BUILD/tiff-4.7.0/libtiff"

echo "== assembling legacy.c from upstream tif_*.c (4 verbatim decoders + shim + driver)"
TIFF_SRC="$UP" OUT="$BUILD" python cref/assemble.py

echo "== compiling C reference ($CC)"
"$CC" -O2 -D_CRT_SECURE_NO_WARNINGS -o "$BUILD/cref_driver" "$BUILD/legacy.c"

echo "== building Rust driver"
cargo build --release --quiet
RUST_DRV=target/release/differential_driver
[ -x "$RUST_DRV" ] || RUST_DRV=target/release/differential_driver.exe

fail=0
inp=tests/vectors/tiff_inputs.txt
gold=tests/vectors/tiff_golden.txt
"$BUILD/cref_driver" < "$inp" | tr -d '\r' > "$BUILD/tiff_c.out"
"$RUST_DRV"          < "$inp" | tr -d '\r' > "$BUILD/tiff_rs.out"
tr -d '\r' < "$gold" > "$BUILD/tiff_gold.norm"
if cmp -s "$BUILD/tiff_c.out" "$BUILD/tiff_rs.out"; then
  echo "OK  tiff: upstream-built C == Rust ($(wc -l < "$inp") cases)"
else
  echo "FAIL tiff: upstream-built C != Rust"; fail=1
fi
if cmp -s "$BUILD/tiff_c.out" "$BUILD/tiff_gold.norm"; then
  echo "OK  tiff: upstream-built C == checked-in golden"
else
  echo "FAIL tiff: upstream-built C != checked-in golden"; fail=1
fi

# The widened envelope: generated (seeded, deterministic) rather than checked in, because some
# lines are ~2 MB of hex. The sha256 pins the generator's output; the claims check checks that every
# stream the generator calls well-formed round-trips through the upstream C decoders.
echo "== generating the widened codec envelope (scripts/gen_wide_vectors.py)"
python scripts/gen_wide_vectors.py gen "$BUILD/tiff_wide_inputs.txt" "$BUILD/tiff_wide_claims.txt"
(cd "$BUILD" && sha256sum -c "../../tests/vectors/tiff_wide_inputs.sha256") || fail=1
winp="$BUILD/tiff_wide_inputs.txt"
wgold=tests/vectors/tiff_wide_golden.txt
"$BUILD/cref_driver" < "$winp" | tr -d '\r' > "$BUILD/tiff_wide_c.out"
"$RUST_DRV"          < "$winp" | tr -d '\r' > "$BUILD/tiff_wide_rs.out"
tr -d '\r' < "$wgold" > "$BUILD/tiff_wide_gold.norm"
if cmp -s "$BUILD/tiff_wide_c.out" "$BUILD/tiff_wide_rs.out"; then
  echo "OK  tiff-wide: upstream-built C == Rust ($(wc -l < "$winp") cases)"
else
  echo "FAIL tiff-wide: upstream-built C != Rust"; fail=1
fi
if cmp -s "$BUILD/tiff_wide_c.out" "$BUILD/tiff_wide_gold.norm"; then
  echo "OK  tiff-wide: upstream-built C == checked-in golden"
else
  echo "FAIL tiff-wide: upstream-built C != checked-in golden"; fail=1
fi
python scripts/gen_wide_vectors.py check "$BUILD/tiff_wide_claims.txt" "$BUILD/tiff_wide_c.out" || fail=1
exit $fail
