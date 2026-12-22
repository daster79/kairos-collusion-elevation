#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Collusion Elevation Contributors
#
# Full 7-Language Verification Suite for kairos-collusion-elevation v1.0.0 (macOS & Linux):
#   0. MIT Clean-Room & Secret Hygiene Audit
#   1. JavaScript/TypeScript ESM npm package (node --test + emitter + npm pack --dry-run)
#   2. Java 21 (javac --release 21 -Xlint:all -Werror, zero external JARs)
#   3. ISO C11 (cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined)
#   4. C++20 (c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined)
#   5. Go (go vet ./... + go test -race -count=1 ./... + go run ./cmd/emit)
#   6. Rust (rustc --test -D warnings + rustc -O -D warnings, zero crates)
#   7. Python 3 (stdlib-only unittest + canonical JSON emitter)
#   8. 7-Way Byte-for-Byte Canonical JSON Parity Check (diff -u == 0 bytes)
#      + Exact 42-field Golden Vector & SHA-256 Verification
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kairos-collusion-elevation-verify.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

CC_BIN="${CC:-cc}"
CXX_BIN="${CXX:-c++}"

JAVAC_BIN=""
JAVA_BIN=""
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
  JAVAC_BIN="$JAVA_HOME/bin/javac"
  JAVA_BIN="$JAVA_HOME/bin/java"
elif [ -x "/opt/homebrew/opt/openjdk@21/bin/javac" ]; then
  JAVAC_BIN="/opt/homebrew/opt/openjdk@21/bin/javac"
  JAVA_BIN="/opt/homebrew/opt/openjdk@21/bin/java"
elif command -v javac >/dev/null 2>&1; then
  JAVAC_BIN="$(command -v javac)"
  JAVA_BIN="$(command -v java)"
else
  echo "ERROR: OpenJDK 21 (javac/java) not found" >&2
  exit 1
fi

echo "=== [0/8] MIT Clean-Room & Secret Hygiene Audit ==="
NON_MIT_PAT="Apach""e-2\.0|Apach""e License|License""Ref-|Propriet""ary"
PATH_SECRET_PAT="/User""s/|/hom""e/|BEGI""N .* PRIVATE KEY|AKI""A[0-9A-Z]{16}"
if grep -rniE "${NON_MIT_PAT}|${PATH_SECRET_PAT}" "$ROOT" --exclude-dir=.git --exclude-dir=node_modules >/dev/null 2>&1; then
  echo "ERROR: Clean-room / license / path hygiene violation detected!" >&2
  grep -rniE "${NON_MIT_PAT}|${PATH_SECRET_PAT}" "$ROOT" --exclude-dir=.git --exclude-dir=node_modules >&2
  exit 1
fi
echo "  [OK] MIT clean-room & path/secret hygiene verified (0 matches)"

echo ""
echo "=== [1/8] JavaScript / TypeScript ESM npm package (node --test + npm pack --dry-run) ==="
node --test "$ROOT/test/"*.test.mjs
node "$ROOT/test/emit_conformance.mjs" > "$BUILD_DIR/js.json"
if command -v npm >/dev/null 2>&1; then
  (cd "$ROOT" && npm pack --dry-run --cache "$BUILD_DIR/npm-cache" 2>&1 | sed 's/^/  [npm] /')
fi

echo ""
echo "=== [2/8] Java 21 (javac --release 21 -Xlint:all -Werror) ==="
mkdir -p "$BUILD_DIR/classes"
"$JAVAC_BIN" --release 21 -Xlint:all -Werror -d "$BUILD_DIR/classes" \
  "$ROOT/java21/src/main/java/org/kairos/elevation/KairosCollusionElevation.java"
"$JAVA_BIN" -cp "$BUILD_DIR/classes" org.kairos.elevation.KairosCollusionElevation > "$BUILD_DIR/java21.json"
echo "  [OK] Java 21 compiled cleanly (-Xlint:all -Werror) and emitted canonical JSON"

echo ""
echo "=== [3/8] ISO C11 (${CC_BIN} -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined) ==="
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$ROOT/c11/kairos_collusion_elevation.c" -o "$BUILD_DIR/kce_c11"
"$BUILD_DIR/kce_c11" > "$BUILD_DIR/c11.json"
echo "  [OK] ISO C11 ASan/UBSan/LSan passed cleanly"

echo ""
echo "=== [4/8] C++20 (${CXX_BIN} -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined) ==="
"$CXX_BIN" -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$ROOT/cpp20/kairos_collusion_elevation.cpp" -o "$BUILD_DIR/kce_cpp20"
"$BUILD_DIR/kce_cpp20" > "$BUILD_DIR/cpp20.json"
echo "  [OK] C++20 ASan/UBSan/LSan passed cleanly"

echo ""
echo "=== [5/8] Go (go vet ./... + go test -race -count=1 ./... + go run ./cmd/emit) ==="
(cd "$ROOT/go" && go vet ./... && go test -race -count=1 ./...)
(cd "$ROOT/go" && go run ./cmd/emit) > "$BUILD_DIR/go.json"

echo ""
echo "=== [6/8] Rust (rustc --test -D warnings & rustc -O -D warnings) ==="
rustc --test -D warnings "$ROOT/rust/kairos_collusion_elevation.rs" -o "$BUILD_DIR/kce_rs_test"
"$BUILD_DIR/kce_rs_test"
rustc -O -D warnings "$ROOT/rust/kairos_collusion_elevation.rs" -o "$BUILD_DIR/kce_rs"
"$BUILD_DIR/kce_rs" > "$BUILD_DIR/rust.json"

echo ""
echo "=== [7/8] Python 3 (zero-dependency unittest + canonical JSON emitter) ==="
python3 -m unittest discover -s "$ROOT/python" -v
python3 "$ROOT/python/kairos_collusion_elevation.py" > "$BUILD_DIR/py.json"

echo ""
echo "=== [8/8] 7-Language Byte-for-Byte Canonical JSON Parity & Golden Vector Check ==="
for lang in java21 c11 cpp20 go rust py; do
  if ! diff -u "$BUILD_DIR/js.json" "$BUILD_DIR/${lang}.json"; then
    echo "ERROR: Parity mismatch between js and ${lang}!" >&2
    exit 1
  fi
  echo "  [OK] js.json == ${lang}.json (diff -u: 0 bytes)"
done

python3 -c '
import hashlib, json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    vectors = json.load(f)
with open(sys.argv[2], "rb") as f:
    raw = f.read()
actual = json.loads(raw.decode("utf-8"))
exp = vectors["expected_canonical_conformance_output"]
if set(actual.keys()) != set(exp.keys()):
    missing = sorted(set(exp.keys()) - set(actual.keys()))
    extra = sorted(set(actual.keys()) - set(exp.keys()))
    sys.stderr.write(f"Key set mismatch: missing={missing}, extra={extra}\n")
    sys.exit(1)
for k, v in exp.items():
    av = actual[k]
    if type(av) is not type(v) or av != v:
        sys.stderr.write(
            f"Vector mismatch on {k}: expected={v!r} ({type(v).__name__}), "
            f"actual={av!r} ({type(av).__name__})\n"
        )
        sys.exit(1)
digest = hashlib.sha256(raw).hexdigest()
expected_digest = vectors["canonical_json_sha256"]
expected_bytes = vectors["canonical_json_bytes"]
if digest != expected_digest or len(raw) != expected_bytes:
    sys.stderr.write(
        f"Digest/length mismatch: actual={digest} ({len(raw)}B), "
        f"expected={expected_digest} ({expected_bytes}B)\n"
    )
    sys.exit(1)
print(f"  [OK] Canonical JSON matches vectors/collusion_elevation_vectors.json ({len(exp)}/{len(exp)} exact fields)")
print(f"  [OK] Canonical JSON SHA-256: {digest} ({len(raw)} bytes)")
' "$ROOT/vectors/collusion_elevation_vectors.json" "$BUILD_DIR/js.json"

echo ""
echo "KAIROS_COLLUSION_ELEVATION_VERIFY_ALL=PASS (7/7 Languages: JS/TS-ESM + Java 21 + C11 + C++20 + Go + Rust + Python 3 100% byte-for-byte parity)"
