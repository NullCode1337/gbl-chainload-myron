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

int gbl_profile_rewrite_bootconfig(uint8_t *buf, size_t len,
                                   const struct gbl_mode2_profile *p) {
    static const char key[] = "androidboot.vbmeta.digest";
    static const char hex[] = "0123456789abcdef";
    const size_t key_len = sizeof(key) - 1u;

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

                        for (size_t j = 0; j < 32u; j++) {
                            uint8_t byte = p->vbh[j];
                            bc[val_off + 2u * j]      = (uint8_t)hex[(byte >> 4) & 0xfu];
                            bc[val_off + 2u * j + 1u] = (uint8_t)hex[byte & 0xfu];
                        }
                        wr32(buf + trailer_off + 4u, bc_checksum32(bc, bc_size));
                        return 1;
                    }
                    return 0;
                }
            }
        }
        if (magic_off <= 8u) break;
    }

    return 0;
}
