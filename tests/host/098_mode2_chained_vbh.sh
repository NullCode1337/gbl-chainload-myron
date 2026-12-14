#!/usr/bin/env bash
# tests/host/098_mode2_chained_vbh.sh — verify chained AVB vbmeta_digest (`vbh`)
# calculation against `avbtool calculate_vbmeta_digest` across:
#   - `gbl mode2 derive` / `gbl mode2 build`
#   - `scripts/mode2-profile.py derive`
#   - `scripts/efisp-package.py --mode 2`
#   - negative gates (partial chain, missing --images-dir, --require-chain)
set -euo pipefail
cd "$(dirname "$0")/../.."

AVBTOOL_BIN="${AVBTOOL:-$(command -v avbtool || true)}"
if [ -z "$AVBTOOL_BIN" ] || [ ! -f "$AVBTOOL_BIN" ]; then
  echo "SKIP: 098 — avbtool not found"
  exit 0
fi

# Test RSA key + openssl needed to sign synthetic AVB images via avbtool.
if ! command -v openssl >/dev/null 2>&1; then
  echo "SKIP: 098 — openssl not found"
  exit 0
fi

: "${SOURCE_DATE_EPOCH:=0}"
export SOURCE_DATE_EPOCH

CARGO_HOME_ARG=()
if [ ! -w "${HOME}/.cargo" ] && [ -d /tmp/cargo_home ]; then
  export CARGO_HOME=/tmp/cargo_home
fi

cargo build --release --quiet -p gbl --offline 2>/dev/null || cargo build --release --quiet -p gbl
make -s -C tests/host/helpers parser_harness
H=tests/host/helpers/parser_harness
PATH="$PWD/target/release:$PATH"; export PATH

OUT=tests/host/.last/098
rm -rf "$OUT"
mkdir -p "$OUT/imgs" "$OUT/partial" "$OUT/empty"

# Generate an RSA-4096 key and extract its AVB public key blob.
openssl genrsa -out "$OUT/testkey.pem" 4096 2>/dev/null
"$AVBTOOL_BIN" extract_public_key --key "$OUT/testkey.pem" --output "$OUT/testkey.avbpubkey"

# Build footer'd boot.img and recovery.img + standalone vbmeta_system.img.
dd if=/dev/zero bs=4096 count=4 of="$OUT/imgs/boot.img" 2>/dev/null
"$AVBTOOL_BIN" add_hash_footer \
  --image "$OUT/imgs/boot.img" \
  --partition_name boot \
  --partition_size 131072 \
  --key "$OUT/testkey.pem" \
  --algorithm SHA256_RSA4096

dd if=/dev/zero bs=4096 count=4 of="$OUT/imgs/recovery.img" 2>/dev/null
"$AVBTOOL_BIN" add_hash_footer \
  --image "$OUT/imgs/recovery.img" \
  --partition_name recovery \
  --partition_size 131072 \
  --key "$OUT/testkey.pem" \
  --algorithm SHA256_RSA4096

"$AVBTOOL_BIN" make_vbmeta_image \
  --key "$OUT/testkey.pem" \
  --algorithm SHA256_RSA4096 \
  --prop com.android.build.system.os_version:17 \
  --output "$OUT/imgs/vbmeta_system.img"

# Root vbmeta.img chaining boot, recovery, vbmeta_system in order.
"$AVBTOOL_BIN" make_vbmeta_image \
  --key "$OUT/testkey.pem" \
  --algorithm SHA256_RSA4096 \
  --chain_partition boot:3:"$OUT/testkey.avbpubkey" \
  --chain_partition recovery:1:"$OUT/testkey.avbpubkey" \
  --chain_partition vbmeta_system:2:"$OUT/testkey.avbpubkey" \
  --prop com.android.build.init_boot.os_version:17 \
  --prop com.android.build.init_boot.security_patch:2026-10-01 \
  --output "$OUT/imgs/vbmeta.img"

EXPECTED_VBH=$("$AVBTOOL_BIN" calculate_vbmeta_digest --image "$OUT/imgs/vbmeta.img" --hash_algorithm sha256)
[ "${#EXPECTED_VBH}" -eq 64 ] || { echo "FAIL: bad avbtool digest '$EXPECTED_VBH'"; exit 1; }

# 1. gbl mode2 derive auto-discovers sibling images and matches avbtool.
gbl mode2 derive "$OUT/imgs/vbmeta.img" -o "$OUT/rust.toml" >"$OUT/rust.log" 2>&1 \
  || { echo "FAIL: gbl mode2 derive failed"; cat "$OUT/rust.log"; exit 1; }
RUST_VBH=$(sed -n 's/^vbh *= *"\([0-9a-f]\{64\}\)"/\1/p' "$OUT/rust.toml")
[ "$RUST_VBH" = "$EXPECTED_VBH" ] \
  || { echo "FAIL: gbl vbh mismatch: got $RUST_VBH, expected $EXPECTED_VBH"; cat "$OUT/rust.toml"; exit 1; }
grep -q '^# chained: boot, recovery, vbmeta_system$' "$OUT/rust.toml" \
  || { echo "FAIL: missing # chained comment in rust.toml"; cat "$OUT/rust.toml"; exit 1; }

# 2. scripts/mode2-profile.py derive matches gbl mode2 derive byte-for-byte.
AVBTOOL="$AVBTOOL_BIN" python3 scripts/mode2-profile.py \
  derive "$OUT/imgs/vbmeta.img" -o "$OUT/py.toml" >"$OUT/py.log" 2>&1 \
  || { echo "FAIL: mode2-profile.py derive failed"; cat "$OUT/py.log"; exit 1; }
cmp "$OUT/py.toml" "$OUT/rust.toml" \
  || { echo "FAIL: Python and Rust chained derive TOMLs differ"; diff -u "$OUT/py.toml" "$OUT/rust.toml" || true; exit 1; }

# 3. Root-only vbh MUST differ from chained vbh.
cp "$OUT/imgs/vbmeta.img" "$OUT/empty/vbmeta.img"
gbl mode2 derive "$OUT/empty/vbmeta.img" -o "$OUT/root_only.toml" 2>"$OUT/root_only.err" \
  || { echo "FAIL: standalone fallback failed"; exit 1; }
grep -q 'warning: vbmeta defines chain partitions' "$OUT/root_only.err" \
  || { echo "FAIL: expected fallback warning on stderr"; cat "$OUT/root_only.err"; exit 1; }
ROOT_ONLY_VBH=$(sed -n 's/^vbh *= *"\([0-9a-f]\{64\}\)"/\1/p' "$OUT/root_only.toml")
[ "$ROOT_ONLY_VBH" != "$EXPECTED_VBH" ] \
  || { echo "FAIL: chained vbh did not differ from root-only vbh"; exit 1; }

# 4. Explicit --images-dir on isolated vbmeta resolves chained vbh.
gbl mode2 build "$OUT/empty/vbmeta.img" --images-dir "$OUT/imgs" -o "$OUT/profile.bin" \
  || { echo "FAIL: gbl mode2 build --images-dir failed"; exit 1; }
python3 - "$OUT/profile.bin" "$EXPECTED_VBH" <<'EOF'
import sys
b = open(sys.argv[1], "rb").read()
assert len(b) == 120
vbh = b[88:120].hex()
assert vbh == sys.argv[2], f"wire vbh {vbh} != {sys.argv[2]}"
EOF

# 5. Negative gates: partial chain, missing --images-dir, and --require-chain must fail.
cp "$OUT/imgs/vbmeta.img" "$OUT/imgs/boot.img" "$OUT/partial/"
if gbl mode2 derive "$OUT/partial/vbmeta.img" -o "$OUT/bad1.toml" >/dev/null 2>&1; then
  echo "FAIL: partial chain directory should have failed"; exit 1
fi
if gbl mode2 derive "$OUT/empty/vbmeta.img" --images-dir "$OUT/empty" -o "$OUT/bad2.toml" >/dev/null 2>&1; then
  echo "FAIL: --images-dir with missing siblings should have failed"; exit 1
fi
if gbl mode2 derive "$OUT/empty/vbmeta.img" --require-chain -o "$OUT/bad3.toml" >/dev/null 2>&1; then
  echo "FAIL: --require-chain with missing siblings should have failed"; exit 1
fi
if AVBTOOL="$AVBTOOL_BIN" python3 scripts/mode2-profile.py derive "$OUT/partial/vbmeta.img" -o "$OUT/bad4.toml" >/dev/null 2>&1; then
  echo "FAIL: Python partial chain directory should have failed"; exit 1
fi

# 6. efisp-package.py --mode 2 embeds the exact chained vbh into the GBLP1 profile.
ABL=$(ls tests/images/*abl*.img 2>/dev/null | head -1 || true)
if [ -n "$ABL" ]; then
  printf 'MZ' > "$OUT/base.efi"
  head -c 4096 /dev/zero >> "$OUT/base.efi"
  python3 scripts/efisp-package.py \
    --abl "$ABL" --mode 2 --efi "$OUT/base.efi" \
    --stock-vbmeta "$OUT/empty/vbmeta.img" \
    --images-dir "$OUT/imgs" \
    --out "$OUT/installed.efi" >"$OUT/pkg.log" 2>&1 \
    || { echo "FAIL: efisp-package.py --mode 2 --images-dir failed"; cat "$OUT/pkg.log"; exit 1; }
  BASE_SZ=$(stat -c%s "$OUT/base.efi")
  tail -c +"$((BASE_SZ + 1))" "$OUT/installed.efi" > "$OUT/payload.bin"
  "$H" find-mode2-profile "$OUT/payload.bin" | grep -q 'status=0 size=120' \
    || { echo "FAIL: GBLP1 mode2 profile missing"; exit 1; }
  python3 - "$OUT/payload.bin" "$EXPECTED_VBH" <<'EOF'
import sys
b = open(sys.argv[1], "rb").read()
idx = b.index(b"GM2P")
vbh = b[idx+88:idx+120].hex()
assert vbh == sys.argv[2], f"packaged vbh {vbh} != {sys.argv[2]}"
EOF
fi

echo "PASS: 098 mode2 chained vbh (avbtool parity)"