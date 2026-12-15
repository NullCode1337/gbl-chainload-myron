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

def build_fdt(initrd_start: int, initrd_end: int) -> bytes:
    strings = b"linux,initrd-start\x00linux,initrd-end\x00model\x00"
    def pad4(b: bytes) -> bytes:
        return b + b"\x00" * ((-len(b)) % 4)
    def prop(name: str, val: bytes) -> bytes:
        noff = strings.index(name.encode() + b"\x00")
        return struct.pack(">III", 3, len(val), noff) + pad4(val)
    dt_struct = b"".join([
        struct.pack(">I", 1) + pad4(b"\x00"),              # root BEGIN_NODE ("")
        prop("model", b"myron\x00"),
        struct.pack(">I", 1) + pad4(b"chosen\x00"),         # chosen BEGIN_NODE
        prop("linux,initrd-start", struct.pack(">Q", initrd_start)),
        prop("linux,initrd-end", struct.pack(">Q", initrd_end)),
        struct.pack(">I", 2),                               # chosen END_NODE
        struct.pack(">I", 2),                               # root END_NODE
        struct.pack(">I", 9),                               # FDT_END
    ])
    off_struct = 40
    off_strings = off_struct + len(dt_struct)
    totalsize = off_strings + len(strings)
    hdr = struct.pack(
        ">IIIIIIIIII",
        0xd00dfeed, totalsize, off_struct, off_strings,
        40, 17, 16, 0, len(strings), len(dt_struct),
    )
    return hdr + dt_struct + strings

def run_update(bc_buf: bytes, fdt_buf: bytes, phys_base: int, tag: str):
    bp = out_dir / f"{tag}_bc.bin"
    fp = out_dir / f"{tag}_fdt.bin"
    bp.write_bytes(bc_buf)
    fp.write_bytes(fdt_buf)
    res = subprocess.run(
        [harness, "update-bootconfig", prof_path, str(bp), str(fp), hex(phys_base)],
        check=True, capture_output=True, text=True,
    )
    lines = res.stdout.strip().splitlines()
    hdr = dict(tok.split("=") for tok in lines[0].split())
    return int(hdr["rewrote"]), int(hdr["fdt_bumped"]), bytes.fromhex(lines[1]), bytes.fromhex(lines[2])

# 7. Missing vbmeta (VERIFICATION_DISABLED): append digest + bump FDT /chosen/linux,initrd-end
phys_base7 = 0xD7600000
bc7_text = (
    b"androidboot.hardware=qcom\n"
    b"androidboot.vendor.qspa=true\n"
    b"\nandroidboot.serialno=123456\n\x00"
)
prefix7 = 4099  # unaligned BootconfigStartAddr
pad7 = (-(prefix7 + len(bc7_text))) % 4
bc7 = bc7_text + b"\x00" * pad7
trailer7 = struct.pack("<II", len(bc7), sum(bc7) & 0xffffffff) + b"#BOOTCONFIG\n"
slack7 = 512
reg7 = (b"\xaa" * prefix7) + bc7 + trailer7 + (b"\x00" * slack7)
old_end7 = phys_base7 + prefix7 + len(bc7) + len(trailer7)
# Place a false 0xd00dfeed magic page earlier and real FDT at page offset 4096
fdt7_real = build_fdt(phys_base7, old_end7)
fdt_region7 = b"\xd0\x0d\xfe\xed" + b"\x00" * (4096 - 4) + fdt7_real + b"\x00" * 256
rw7, bumped7, bc7_out_buf, fdt7_out_buf = run_update(reg7, fdt_region7, phys_base7, "case7")
assert rw7 == 1 and bumped7 == 1, f"expected rw=1 bumped=1, got {rw7}/{bumped7}"
m7 = bc7_out_buf.rfind(b"#BOOTCONFIG\n")
sz7, chk7 = struct.unpack("<II", bc7_out_buf[m7 - 8:m7])
bc7_body = bc7_out_buf[m7 - 8 - sz7:m7 - 8]
assert chk7 == (sum(bc7_body) & 0xffffffff), "appended bootconfig checksum mismatch"
text7 = bc7_body.split(b"\x00", 1)[0]
assert f"androidboot.vbmeta.digest={expected_vbh}".encode() in text7, text7
delta7 = (phys_base7 + m7 + 12) - old_end7
assert (delta7 & 3) == 0 and delta7 > 0
new_end_in_fdt = struct.unpack(">Q", fdt7_out_buf[4096 + fdt7_real.index(struct.pack(">Q", old_end7)):][:8])[0]
assert new_end_in_fdt == old_end7 + delta7

# 8. Missing vbmeta with wrong linux,initrd-end or insufficient slack must NOT mutate
fdt_wrong = b"\x00" * 4096 + build_fdt(phys_base7, old_end7 ^ 0x1000)
rw8a, bumped8a, bc8a, fdt8a = run_update(reg7, fdt_wrong, phys_base7, "case8a")
assert rw8a == 0 and bumped8a == 0 and bc8a == reg7 and fdt8a == fdt_wrong
reg8_tight = (b"\xaa" * prefix7) + bc7 + trailer7 + (b"\x00" * 16)
rw8b, bumped8b, bc8b, fdt8b = run_update(reg8_tight, fdt_region7, phys_base7, "case8b")
assert rw8b == 0 and bumped8b == 0 and bc8b == reg8_tight and fdt8b == fdt_region7

print("PASS: 099 mode2 bootconfig digest rewrite")
PY
