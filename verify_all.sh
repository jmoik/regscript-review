#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD="$ROOT/build"
mkdir -p "$BUILD"

EXPECTED_COMMIT="535375fa7388d2b84dd56dd740b8e213699cce79"
REGSCRIPT_DIR="${REGSCRIPT_DIR:-$ROOT/upstream-regscript}"

if [ ! -d "$REGSCRIPT_DIR/interpreter" ]; then
    echo "REGSCRIPT_DIR ($REGSCRIPT_DIR) not found. Cloning JeremyRubin/regscript @ $EXPECTED_COMMIT..."
    git clone https://github.com/JeremyRubin/regscript "$REGSCRIPT_DIR"
    git -C "$REGSCRIPT_DIR" checkout "$EXPECTED_COMMIT"
fi

if [ -d "$REGSCRIPT_DIR/.git" ]; then
    ACTUAL_COMMIT="$(git -C "$REGSCRIPT_DIR" rev-parse HEAD)"
    if [ "$ACTUAL_COMMIT" != "$EXPECTED_COMMIT" ]; then
        echo "WARNING: $REGSCRIPT_DIR is at $ACTUAL_COMMIT (expected $EXPECTED_COMMIT)" >&2
    fi
fi

# Toolchain detection (supports macOS Homebrew LLVM/Apple Clang and Linux GCC/Clang)
CC="${CC:-$(command -v /opt/homebrew/opt/llvm/bin/clang || command -v clang || command -v cc)}"
CXX="${CXX:-$(command -v /opt/homebrew/opt/llvm/bin/clang++ || command -v clang++ || command -v c++)}"

OPENSSL_CFLAGS=""
OPENSSL_LIBS="-lcrypto"
ZSTD_CFLAGS=""
ZSTD_LIBS="-lzstd"

if command -v pkg-config >/dev/null 2>&1; then
    OPENSSL_CFLAGS="$(pkg-config --cflags openssl 2>/dev/null || true)"
    OPENSSL_LIBS="$(pkg-config --libs openssl 2>/dev/null || echo -lcrypto)"
    ZSTD_CFLAGS="$(pkg-config --cflags libzstd 2>/dev/null || true)"
    ZSTD_LIBS="$(pkg-config --libs libzstd 2>/dev/null || echo -lzstd)"
fi
if [ -d /opt/homebrew/opt/openssl@3/include ]; then
    OPENSSL_CFLAGS="-I/opt/homebrew/opt/openssl@3/include"
    OPENSSL_LIBS="-L/opt/homebrew/opt/openssl@3/lib -lcrypto"
fi
if [ -d /opt/homebrew/opt/zstd/include ]; then
    ZSTD_CFLAGS="-I/opt/homebrew/opt/zstd/include"
    ZSTD_LIBS="-L/opt/homebrew/opt/zstd/lib -lzstd"
fi

# Find Python 3.14+ for Issues 04 and 06 (upstream's demo/ uses compression.zstd)
PYTHON3=""
for cand in "${PYTHON:-}" /opt/homebrew/bin/python3 python3.15 python3.14 python3; do
    [ -n "$cand" ] && command -v "$cand" >/dev/null 2>&1 || continue
    if "$cand" -I -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)' 2>/dev/null; then
        PYTHON3="$(command -v "$cand")"
        break
    fi
done

INTERP="$REGSCRIPT_DIR/interpreter"
Z16DIR="$REGSCRIPT_DIR/p2mr-program-compression"
CORE_SRCS=(
    "$INTERP/verify.c"
    "$INTERP/workspace.c"
    "$INTERP/memory.c"
    "$INTERP/values.c"
    "$INTERP/policy.c"
    "$INTERP/hash.c"
    "$INTERP/sha256.c"
)

echo "=== Toolchain ==="
echo "  REGSCRIPT_DIR : $REGSCRIPT_DIR"
echo "  CC / CXX      : $CC / $CXX"
echo "  PYTHON3 (>=3.14): ${PYTHON3:-NOT FOUND (Issues 04 and 06 will be skipped)}"
echo

echo "=== Building shared RegScript core objects ==="
"$CC" -std=c11 -O2 -fPIC -I"$INTERP" -c "$INTERP/sha256.c" -o "$BUILD/sha256.o"
"$CC" -std=c11 -O2 -fPIC -I"$Z16DIR" -c "$Z16DIR/z16.c" -o "$BUILD/z16.o"
CORE_OBJS=()
for src in "${CORE_SRCS[@]}"; do
    base="$(basename "$src" .c)"
    "$CC" -std=c11 -O2 -fPIC -I"$INTERP" -c "$src" -o "$BUILD/${base}.o"
    CORE_OBJS+=("$BUILD/${base}.o")
done

echo
echo "======================================================================"
echo "ISSUE 01: Compression before dispatch lifts Tapscript's size bound 16x"
echo "======================================================================"
"$CXX" -std=c++20 -O2 -I"$Z16DIR" -I"$INTERP" $OPENSSL_CFLAGS $ZSTD_CFLAGS \
    "$ROOT/issues/01-compression-0xc0-dos/repro.cpp" "$BUILD/z16.o" "$BUILD/sha256.o" \
    $OPENSSL_LIBS $ZSTD_LIBS -o "$BUILD/repro_01"
"$BUILD/repro_01"

echo
echo "======================================================================"
echo "ISSUE 02: The compute budget comes on top of block weight"
echo "======================================================================"
"$CC" -std=c11 -O2 -I"$INTERP" \
    "$ROOT/issues/02-budget-double-stacking/repro.c" "${CORE_OBJS[@]}" \
    -o "$BUILD/repro_02"
"$BUILD/repro_02"

echo
echo "======================================================================"
echo "ISSUE 03: REDUCE costs one tick for up to 520 byte pairs"
echo "======================================================================"
# Build native VM (NEON on arm64; scalar on x86_64/riscv)
"$CC" -std=c11 -O2 -I"$INTERP" \
    "$ROOT/issues/03-reduce-scalar-underpricing/repro.c" "${CORE_OBJS[@]}" \
    -o "$BUILD/repro_03_native"
# Build portable non-NEON fallback at normal -O2 (the exact path compiled on x86_64/RISC-V)
"$CC" -std=c11 -O2 -U__ARM_NEON -I"$INTERP" \
    "$INTERP/verify.c" "$INTERP/workspace.c" "$INTERP/memory.c" "$INTERP/values.c" \
    "$INTERP/policy.c" "$INTERP/hash.c" "$INTERP/sha256.c" \
    "$ROOT/issues/03-reduce-scalar-underpricing/repro.c" \
    -o "$BUILD/repro_03_no_neon"
"$BUILD/repro_03_native" "native (-O2)"
"$BUILD/repro_03_no_neon" "portable fallback (-O2 -U__ARM_NEON)"

echo
echo "======================================================================"
echo "ISSUE 04: Anyone can re-encode a signed program"
echo "======================================================================"
if [ -n "$PYTHON3" ]; then
    "$PYTHON3" -I "$ROOT/issues/04-program-reencoding/repro.py" "$REGSCRIPT_DIR"
else
    echo "SKIPPED: Python 3.14+ not found."
fi

echo
echo "======================================================================"
echo "ISSUE 05: A later leaf's budget header can split the chain"
echo "======================================================================"
"$CC" -std=c11 -O2 -I"$INTERP" \
    "$ROOT/issues/05-later-leaf-budget/repro.c" "${CORE_OBJS[@]}" \
    -o "$BUILD/repro_05"
"$BUILD/repro_05"

echo
echo "======================================================================"
echo "ISSUE 06: The C verifier does not enforce the page-read rule"
echo "======================================================================"
SHLIB_EXT="so"
SHLIB_FLAGS="-shared"
if [ "$(uname -s)" = "Darwin" ]; then
    SHLIB_EXT="dylib"
    SHLIB_FLAGS="-dynamiclib"
fi
"$CC" -std=c11 -O2 -fPIC $SHLIB_FLAGS -I"$INTERP" -I"$Z16DIR" \
    "$ROOT/issues/06-p2-c-vs-python-split/helper.c" "${CORE_OBJS[@]}" "$BUILD/z16.o" \
    -o "$BUILD/libissue06.$SHLIB_EXT"
if [ -n "$PYTHON3" ]; then
    "$PYTHON3" -I "$ROOT/issues/06-p2-c-vs-python-split/repro.py" \
        "$REGSCRIPT_DIR" "$BUILD/libissue06.$SHLIB_EXT"
else
    echo "SKIPPED: Python 3.14+ not found."
fi

echo
echo "======================================================================"
echo "ISSUE 07: A failed host callback looks like an invalid spend"
echo "======================================================================"
"$CC" -std=c11 -O2 -I"$INTERP" $OPENSSL_CFLAGS \
    "$ROOT/issues/07-callback-error-conflation/repro.c" "${CORE_OBJS[@]}" \
    "$INTERP/openssl_hash.c" $OPENSSL_LIBS -o "$BUILD/repro_07"
"$BUILD/repro_07"

echo
echo "======================================================================"
echo "ISSUE 08: The curve document gives an outdated LOADCURVE header"
echo "======================================================================"
"$CC" -std=c11 -O2 -I"$INTERP" \
    "$ROOT/issues/08-stale-loadcurve-header/repro.c" "${CORE_OBJS[@]}" \
    -o "$BUILD/repro_08"
"$BUILD/repro_08"

echo
echo "======================================================================"
echo "DESIGN 06: A failed check without VERIFY still spends"
echo "======================================================================"
"$CC" -std=c11 -O2 -I"$INTERP" \
    "$ROOT/design/06-explicit-verify/repro.c" "${CORE_OBJS[@]}" \
    -o "$BUILD/design_06"
"$BUILD/design_06"

echo
echo "=== ALL REPRODUCTIONS COMPLETED ==="
