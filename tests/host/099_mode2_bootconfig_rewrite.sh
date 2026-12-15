#!/usr/bin/env bash
# tests/host/099_mode2_bootconfig_rewrite.sh — verify EbsHook bootconfig
# digest rewrite primitive (gbl_profile_rewrite_bootconfig) in ProfileRewrite.c.
set -euo pipefail
cd "$(dirname "$0")/../.."

OUT="tests/host/.last/099"
mkdir -p "$OUT"

cargo build --release --offline --quiet -p gbl -p mode2-profile-core
make -s -C tests/host/helpers mode2_harness

HARNESS="tests/host/helpers/mode2_harness"
GBL="./target/release/gbl"

cat > "$OUT/profile.toml" <<'TOML'
version        = 1
is_unlocked    = 0
color          = 0
system_version = 0x44000
system_spl     = 0x9AA
rot_digest     = "1111111111111111111111111111111111111111111111111111111111111111"
pubkey_digest  = "2222222222222222222222222222222222222222222222222222222222222222"
vbh            = "6956996f22c61641ad921fc3fb2cad5b5c05ad05e7da116a8d49c7ad4ae8aaaa"
TOML
"$GBL" mode2 compile "$OUT/profile.toml" -o "$OUT/profile.bin" >/dev/null

python3 - "$HARNESS" "$OUT/profile.bin" "$OUT" <<'PY'
import struct, subprocess, sys, pathlib

harness, prof_path, out_dir = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
expected_vbh = "6956996f22c61641ad921fc3fb2cad5b5c05ad05e7da116a8d49c7ad4ae8aaaa"
orig_digest = "ea6c0c123092f7b7234aa147f65559d5ec739abc458bfb98fddd1fc48d1ef795"

def make_region(bc_text: bytes, prefix_pad: int = 4096, suffix_pad: int = 1024, corrupt_sum: bool = False) -> bytes:
    pad = (-len(bc_text)) % 4
    bc = bc_text + b"\x00" * pad
    bc_size = len(bc)
    bc_sum = sum(bc) & 0xffffffff
    if corrupt_sum:
        bc_sum ^= 1
    trailer = struct.pack("<II", bc_size, bc_sum) + b"#BOOTCONFIG\n"
    return (b"\xaa" * prefix_pad) + bc + trailer + (b"\x00" * suffix_pad)

def run_rewrite(buf: bytes, name: str):
    p = out_dir / name
    p.write_bytes(buf)
    res = subprocess.run([harness, "rewrite-bootconfig", prof_path, str(p)],
                         check=True, capture_output=True, text=True)
    lines = res.stdout.strip().splitlines()
    assert lines[0].startswith("rewrote="), lines
    rewrote = int(lines[0].split("=")[1])
    out_bytes = bytes.fromhex(lines[1]) if len(lines) > 1 else b""
    return rewrote, out_bytes

# 1. Standard Qualcomm UpdateCmdLine bootconfig block (preceded by ramdisk noise, followed by zero slack)
bc1 = (
    b"\n"
    b"androidboot.vbmeta.device=PARTUUID=0000\n"
    b"androidboot.vbmeta.avb_version=1.3\n"
    b"androidboot.vbmeta.device_state=unlocked\n"
    b"androidboot.vbmeta.hash_alg=sha256\n"
    b"androidboot.vbmeta.size=131072\n"
    + f"androidboot.vbmeta.digest={orig_digest}\n".encode()
    + b"androidboot.veritymode=enforcing\n"
)
reg1 = make_region(bc1, prefix_pad=4096, suffix_pad=512)
rw, out1 = run_rewrite(reg1, "case1.bin")
assert rw == 1, f"expected rewrite=1, got {rw}"
assert len(out1) == len(reg1)
assert out1[:4096] == b"\xaa" * 4096
assert out1[-512:] == b"\x00" * 512
magic_idx = out1.rfind(b"#BOOTCONFIG\n")
assert magic_idx > 4096
sz, chk = struct.unpack("<II", out1[magic_idx - 8:magic_idx])
bc_out = out1[magic_idx - 8 - sz:magic_idx - 8]
assert chk == (sum(bc_out) & 0xffffffff), "checksum mismatch after rewrite"
assert expected_vbh.encode() in bc_out
assert orig_digest.encode() not in bc_out

# 2. Quoted bootconfig value variant with spaces around '='
bc2 = f'androidboot.vbmeta.digest = "{orig_digest.upper()}"\n'.encode()
reg2 = make_region(bc2, prefix_pad=128, suffix_pad=16)
rw2, out2 = run_rewrite(reg2, "case2.bin")
assert rw2 == 1
m2 = out2.rfind(b"#BOOTCONFIG\n")
sz2, chk2 = struct.unpack("<II", out2[m2 - 8:m2])
bc2_out = out2[m2 - 8 - sz2:m2 - 8]
assert chk2 == (sum(bc2_out) & 0xffffffff)
assert f'androidboot.vbmeta.digest = "{expected_vbh}"'.encode() in bc2_out

# 3. Corrupted checksum must NOT be touched
reg3 = make_region(bc1, prefix_pad=64, suffix_pad=64, corrupt_sum=True)
rw3, out3 = run_rewrite(reg3, "case3.bin")
assert rw3 == 0 and out3 == reg3

# 4. Missing key returns 0 and leaves buffer untouched
reg4 = make_region(b"\nandroidboot.veritymode=enforcing\nandroidboot.hardware=qcom\n")
rw4, out4 = run_rewrite(reg4, "case4.bin")
assert rw4 == 0 and out4 == reg4

# 5. Substring key (my.androidboot.vbmeta.digest=...) must not match
bc5 = f"my.androidboot.vbmeta.digest={orig_digest}\n".encode()
reg5 = make_region(bc5)
rw5, out5 = run_rewrite(reg5, "case5.bin")
assert rw5 == 0 and out5 == reg5

# 6. Unaligned BootconfigStartAddr: AddBootConfigTrailer aligns end addr to 4B,
# leaving bc_size % 4 != 0 (observed on myron when VendorRamdiskSize + RamdiskSize is unaligned).
prefix_pad6 = 4099
pad6 = (-(prefix_pad6 + len(bc1))) % 4
bc6 = bc1 + b"\x00" * pad6
assert (len(bc6) & 3) == 1, f"expected bc_size % 4 == 1, got {len(bc6)}"
trailer6 = struct.pack("<II", len(bc6), sum(bc6) & 0xffffffff) + b"#BOOTCONFIG\n"
reg6 = (b"\xaa" * prefix_pad6) + bc6 + trailer6 + (b"\x00" * 512)
rw6, out6 = run_rewrite(reg6, "case6.bin")
assert rw6 == 1, f"expected rewrite=1 for unaligned bc_size, got {rw6}"
m6 = out6.rfind(b"#BOOTCONFIG\n")
sz6, chk6 = struct.unpack("<II", out6[m6 - 8:m6])
assert sz6 == len(bc6)
bc6_out = out6[m6 - 8 - sz6:m6 - 8]
assert chk6 == (sum(bc6_out) & 0xffffffff)
assert expected_vbh.encode() in bc6_out
assert orig_digest.encode() not in bc6_out

print("PASS: 099 mode2 bootconfig digest rewrite")
PY
