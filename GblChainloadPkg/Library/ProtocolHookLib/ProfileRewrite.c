/* GblChainloadPkg/Library/ProtocolHookLib/ProfileRewrite.c — pure-logic
   KM/SPSS rewrite. Field offsets cross-checked against
   ~/gbl_root_canoe/tools/keymaster_wire.h and QseecomHook.c's decoder. */
#include "ProfileRewrite.h"

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wrbytes(uint8_t *dst, const uint8_t *src, size_t n) {
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
}

/* SET_ROT (44B):  {cmd@0, RotOffset@4, RotSize@8, RotDigest[32]@12} */
static void rewrite_set_rot(uint8_t *b, const struct gbl_mode2_profile *p) {
    wrbytes(b + 12, p->rot_digest, 32);
}
/* SET_VERSION (12B): {cmd@0, OsVersion@4, OsPatchLevel@8} */
static void rewrite_set_version(uint8_t *b, const struct gbl_mode2_profile *p) {
    wr32(b + 4, p->system_version);
    wr32(b + 8, p->system_spl);
}
/* SET_BOOT_STATE (64B): {cmd@0, Version@4, Offset@8, Size@12,
     BootState{IsUnlocked@16, PublicKey[32]@20, Color@52,
               SystemVersion@56, SystemSecurityLevel@60}} */
static void rewrite_set_boot_state(uint8_t *b,
                                   const struct gbl_mode2_profile *p) {
    wr32(b + 16, p->is_unlocked);
    wrbytes(b + 20, p->pubkey_digest, 32);
    wr32(b + 52, p->color);
    wr32(b + 56, p->system_version);
    wr32(b + 60, p->system_spl);
}
/* SET_VBH (36B): {cmd@0, Vbh[32]@4} */
static void rewrite_set_vbh(uint8_t *b, const struct gbl_mode2_profile *p) {
    wrbytes(b + 4, p->vbh, 32);
}

int gbl_profile_rewrite_km(uint32_t cmd_id, uint8_t *buf, uint32_t len,
                      const struct gbl_mode2_profile *p) {
    if (buf == NULL || p == NULL) return 0;
    switch (cmd_id) {
        case GBL_KM_CMD_SET_ROT:
            if (len != GBL_KM_LEN_SET_ROT) return 0;
            rewrite_set_rot(buf, p); return 1;
        case GBL_KM_CMD_SET_VERSION:
            if (len != GBL_KM_LEN_SET_VERSION) return 0;
            rewrite_set_version(buf, p); return 1;
        case GBL_KM_CMD_SET_BOOT_STATE:
            if (len != GBL_KM_LEN_SET_BOOT_STATE) return 0;
            rewrite_set_boot_state(buf, p); return 1;
        case GBL_KM_CMD_SET_VBH:
            if (len != GBL_KM_LEN_SET_VBH) return 0;
            rewrite_set_vbh(buf, p); return 1;
        default:
            return 0;
    }
}

int gbl_profile_rewrite_spss(uint8_t *info, uint32_t info_len,
                        const struct gbl_mode2_profile *p) {
    if (info == NULL || p == NULL || info_len < GBL_SPSS_INFO_LEN) return 0;
    rewrite_set_rot(info + 0, p);          /* RoT sub-struct  @0  (44) */
    rewrite_set_boot_state(info + 44, p);  /* BootState       @44 (64) */
    rewrite_set_vbh(info + 108, p);        /* Vbh             @108(36) */
    return 1;
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t rd32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64_be(const uint8_t *p) {
    return ((uint64_t)rd32_be(p) << 32) | (uint64_t)rd32_be(p + 4);
}

static void wr64_be(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xffu);
        v >>= 8;
    }
}

static int match_cstr_bounded(const uint8_t *buf, size_t limit, const char *lit) {
    size_t i = 0;
    while (i < limit && lit[i] != '\0') {
        if (buf[i] != (uint8_t)lit[i]) return 0;
        i++;
    }
    return i < limit && lit[i] == '\0' && buf[i] == '\0';
}

/* Locate `/chosen/linux,initrd-end` in a single FDT when its current u64
   value equals `expected_end`. Bounds-checked against malformed/false magic. */
static uint8_t *fdt_find_chosen_initrd_end(uint8_t *fdt, size_t max_len,
                                          uint64_t expected_end) {
    if (fdt == NULL || max_len < 40u) return NULL;
    if (rd32_be(fdt) != 0xd00dfeedU) return NULL;

    uint32_t totalsize       = rd32_be(fdt + 4u);
    uint32_t off_dt_struct   = rd32_be(fdt + 8u);
    uint32_t off_dt_strings  = rd32_be(fdt + 12u);
    uint32_t version         = rd32_be(fdt + 20u);
    uint32_t size_dt_strings = rd32_be(fdt + 32u);
    uint32_t size_dt_struct  = rd32_be(fdt + 36u);

    if (totalsize < 40u || totalsize > 4u * 1024u * 1024u ||
        (size_t)totalsize > max_len ||
        version < 16u || version > 20u ||
        off_dt_struct < 40u || off_dt_struct >= totalsize || (off_dt_struct & 3u) != 0u ||
        size_dt_struct > totalsize - off_dt_struct ||
        off_dt_strings < 40u || off_dt_strings > totalsize ||
        size_dt_strings > totalsize - off_dt_strings) {
        return NULL;
    }

    size_t pos = (size_t)off_dt_struct;
    size_t end = pos + (size_t)size_dt_struct;
    int depth = 0;
    int chosen_depth = -1;

    while (pos + 4u <= end) {
        uint32_t tok = rd32_be(fdt + pos);
        pos += 4u;

        if (tok == 1u) { /* FDT_BEGIN_NODE */
            size_t nlen = 0;
            while (pos + nlen < end && fdt[pos + nlen] != '\0') {
                nlen++;
            }
            if (pos + nlen >= end) return NULL;
            if (depth == 1 && match_cstr_bounded(fdt + pos, end - pos, "chosen")) {
                chosen_depth = 1;
            }
            depth++;
            size_t step = (nlen + 1u + 3u) & ~(size_t)3u;
            if (step > end - pos) return NULL;
            pos += step;
        } else if (tok == 2u) { /* FDT_END_NODE */
            if (depth <= 0) return NULL;
            depth--;
            if (depth == chosen_depth) {
                chosen_depth = -1;
            }
        } else if (tok == 3u) { /* FDT_PROP */
            if (pos + 8u > end) return NULL;
            uint32_t plen    = rd32_be(fdt + pos);
            uint32_t nameoff = rd32_be(fdt + pos + 4u);
            pos += 8u;
            if ((size_t)plen > end - pos) return NULL;
            size_t aligned = ((size_t)plen + 3u) & ~(size_t)3u;
            if (aligned < (size_t)plen || aligned > end - pos) return NULL;

            if (chosen_depth == 1 && depth == 2 && plen == 8u &&
                nameoff < size_dt_strings &&
                match_cstr_bounded(fdt + off_dt_strings + nameoff,
                                   (size_t)(size_dt_strings - nameoff),
                                   "linux,initrd-end")) {
                return (rd64_be(fdt + pos) == expected_end) ? (fdt + pos) : NULL;
            }
            pos += aligned;
        } else if (tok == 4u) { /* FDT_NOP */
            continue;
        } else if (tok == 9u) { /* FDT_END */
            break;
        } else {
            return NULL;
        }
    }

    return NULL;
}

static uint8_t *find_fdt_initrd_end_in_range(uint8_t *base, size_t len,
                                             uint64_t expected_end) {
    if (base == NULL || len < 40u) return NULL;

    /* DeviceTreeLoadAddr is page-aligned in BootLinux (2048/4096B pages);
       scanning backwards from the top hits it in microseconds. */
    size_t off = ((len - 40u) / 2048u) * 2048u;
    for (;;) {
        uint8_t *cand = base + off;
        if (cand[0] == 0xd0u && cand[1] == 0x0du &&
            cand[2] == 0xfeu && cand[3] == 0xedu) {
            uint8_t *prop = fdt_find_chosen_initrd_end(cand, len - off, expected_end);
            if (prop != NULL) return prop;
        }
        if (off < 2048u) break;
        off -= 2048u;
    }
    return NULL;
}

static uint32_t bc_checksum32(const uint8_t *p, uint32_t n) {
    uint32_t sum = 0;
    for (uint32_t i = 0; i < n; i++) {
        sum += (uint32_t)p[i];
    }
    return sum;
}

static int is_hex_byte(uint8_t c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int is_bootconfig_delim(uint8_t c) {
    return c == '\n' || c == '\r' || c == '\t' ||
           c == ' ' || c == '"' || c == ',' || c == ';' || c == '\0';
}

static int match_bytes(const uint8_t *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != (uint8_t)b[i]) return 0;
    }
    return 1;
}

static void write_vbh_hex(uint8_t *dst, const struct gbl_mode2_profile *p) {
    static const char hex[] = "0123456789abcdef";
    for (size_t j = 0; j < 32u; j++) {
        uint8_t byte = p->vbh[j];
        dst[2u * j]      = (uint8_t)hex[(byte >> 4) & 0xfu];
        dst[2u * j + 1u] = (uint8_t)hex[byte & 0xfu];
    }
}

int gbl_profile_update_bootconfig(uint8_t *buf, size_t len,
                                  const struct gbl_mode2_profile *p,
                                  uint64_t buf_phys_base,
                                  uint8_t *fdt_search_base,
                                  size_t fdt_search_len,
                                  uint8_t **out_fdt_prop) {
    static const char key[] = "androidboot.vbmeta.digest";
    const size_t key_len = sizeof(key) - 1u;

    if (out_fdt_prop != NULL) {
        *out_fdt_prop = NULL;
    }
    if (buf == NULL || p == NULL || len < GBL_BOOTCONFIG_TRAILER_LEN + 32u) {
        return 0;
    }

    for (size_t magic_off = len - GBL_BOOTCONFIG_MAGIC_LEN; ; magic_off--) {
        if (buf[magic_off] == '#' &&
            match_bytes(buf + magic_off, GBL_BOOTCONFIG_MAGIC, GBL_BOOTCONFIG_MAGIC_LEN)) {
            size_t trailer_off = magic_off - 8u;
            uint32_t bc_size = rd32(buf + trailer_off);
            uint32_t bc_sum  = rd32(buf + trailer_off + 4u);

            /* Qualcomm's AddBootConfigTrailer() aligns the trailer address
               (BootconfigStartAddr + bc_size) to 4 bytes, not bc_size itself;
               unaligned ramdisk sizes leave (bc_size & 3) != 0. */
            if (bc_size >= 32u && bc_size <= 65536u &&
                trailer_off >= (size_t)bc_size) {
                uint8_t *bc = buf + (trailer_off - (size_t)bc_size);
                if (bc_checksum32(bc, bc_size) == bc_sum) {
                    for (size_t i = 0; i + key_len + 1u + 64u <= (size_t)bc_size; i++) {
                        if (i > 0u && bc[i - 1u] != '\n' && bc[i - 1u] != '\r' &&
                            bc[i - 1u] != '\t' && bc[i - 1u] != ' ' &&
                            bc[i - 1u] != '\0') {
                            continue;
                        }
                        if (!match_bytes(bc + i, key, key_len)) continue;

                        size_t val_off = i + key_len;
                        while (val_off < (size_t)bc_size &&
                               (bc[val_off] == ' ' || bc[val_off] == '\t')) {
                            val_off++;
                        }
                        if (val_off >= (size_t)bc_size || bc[val_off] != '=') {
                            continue;
                        }
                        val_off++;
                        while (val_off < (size_t)bc_size &&
                               (bc[val_off] == ' ' || bc[val_off] == '\t')) {
                            val_off++;
                        }
                        if (val_off < (size_t)bc_size && bc[val_off] == '"') {
                            val_off++;
                        }
                        if (val_off + 64u > (size_t)bc_size) continue;

                        int all_hex = 1;
                        for (size_t j = 0; j < 64u; j++) {
                            if (!is_hex_byte(bc[val_off + j])) {
                                all_hex = 0;
                                break;
                            }
                        }
                        if (!all_hex) continue;

                        if (val_off + 64u < (size_t)bc_size &&
                            !is_bootconfig_delim(bc[val_off + 64u])) {
                            continue;
                        }

                        write_vbh_hex(bc + val_off, p);
                        wr32(buf + trailer_off + 4u, bc_checksum32(bc, bc_size));
                        return 1;
                    }

                    /* Key absent (e.g. vbmeta VERIFICATION_DISABLED): append
                       before trailing NUL padding, bump trailer, and update
                       DTB /chosen/linux,initrd-end atomically. */
                    if (fdt_search_base == NULL || fdt_search_len < 40u ||
                        out_fdt_prop == NULL) {
                        return 0;
                    }

                    size_t text_end = 0;
                    while (text_end < (size_t)bc_size && bc[text_end] != '\0') {
                        text_end++;
                    }
                    size_t need_nl = (text_end > 0u && bc[text_end - 1u] != '\n') ? 1u : 0u;
                    size_t min_new_size = text_end + need_nl + key_len + 1u + 64u + 2u;
                    size_t target = (min_new_size > (size_t)bc_size)
                                      ? min_new_size
                                      : (size_t)bc_size;
                    /* Preserve 4-byte physical alignment of the trailer. */
                    size_t delta = ((target - (size_t)bc_size) + 3u) & ~(size_t)3u;
                    size_t new_bc_size = (size_t)bc_size + delta;
                    size_t old_end_off = magic_off + GBL_BOOTCONFIG_MAGIC_LEN;

                    if (new_bc_size > 65536u || delta > len - old_end_off) {
                        return 0;
                    }

                    uint64_t old_end_phys = buf_phys_base + (uint64_t)old_end_off;
                    uint8_t *prop = find_fdt_initrd_end_in_range(
                        fdt_search_base, fdt_search_len, old_end_phys);
                    if (prop == NULL) {
                        return 0;
                    }

                    if (need_nl) {
                        bc[text_end++] = '\n';
                    }
                    wrbytes(bc + text_end, (const uint8_t *)key, key_len);
                    text_end += key_len;
                    bc[text_end++] = '=';
                    write_vbh_hex(bc + text_end, p);
                    text_end += 64u;
                    bc[text_end++] = '\n';
                    bc[text_end++] = '\0';
                    while (text_end < new_bc_size) {
                        bc[text_end++] = '\0';
                    }

                    uint8_t *new_t = buf + trailer_off + delta;
                    wr32(new_t, (uint32_t)new_bc_size);
                    wr32(new_t + 4u, bc_checksum32(bc, (uint32_t)new_bc_size));
                    wrbytes(new_t + 8u, (const uint8_t *)GBL_BOOTCONFIG_MAGIC,
                            GBL_BOOTCONFIG_MAGIC_LEN);

                    wr64_be(prop, old_end_phys + (uint64_t)delta);
                    *out_fdt_prop = prop;
                    return 1;
                }
            }
        }
        if (magic_off <= 8u) break;
    }

    return 0;
}

int gbl_profile_rewrite_bootconfig(uint8_t *buf, size_t len,
                                   const struct gbl_mode2_profile *p) {
    return gbl_profile_update_bootconfig(buf, len, p, 0u, NULL, 0u, NULL);
}
