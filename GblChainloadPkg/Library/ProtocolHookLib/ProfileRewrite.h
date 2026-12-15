/* GblChainloadPkg/Library/ProtocolHookLib/ProfileRewrite.h — pure-logic
   KM/SPSS buffer rewrite. No EDK2 dependency; host-testable. */
#ifndef GBL_PROFILE_REWRITE_H_
#define GBL_PROFILE_REWRITE_H_

#ifdef GBL_HOST_BUILD
# include <stdint.h>
# include <stddef.h>
#else
# include <Uefi.h>
#ifndef GBL_COMPAT_TYPES_DEFINED
# define GBL_COMPAT_TYPES_DEFINED
  typedef UINT8  uint8_t;
  typedef UINT16 uint16_t;
  typedef UINT32 uint32_t;
  typedef INT32  int32_t;
#endif
#ifndef GBL_COMPAT_UINT64_DEFINED
# define GBL_COMPAT_UINT64_DEFINED
  typedef UINT64 uint64_t;
#endif
# ifndef _SIZE_T
#  define _SIZE_T
   typedef __SIZE_TYPE__ size_t;
# endif
#endif

#include "../../../crates/mode2-profile-core/include/mode2_profile_ffi.h"

/* KeyMaster wire sizes (KEYMASTER_UTILS_CMD_ID = 0x200 + N). */
#define GBL_KM_CMD_SET_ROT          0x00000201u
#define GBL_KM_CMD_SET_VERSION      0x00000207u
#define GBL_KM_CMD_SET_BOOT_STATE   0x00000208u
#define GBL_KM_CMD_SET_VBH          0x00000211u
#define GBL_KM_LEN_SET_ROT          44u
#define GBL_KM_LEN_SET_VERSION      12u
#define GBL_KM_LEN_SET_BOOT_STATE   64u
#define GBL_KM_LEN_SET_VBH          36u

/* Rewrite a KM send buffer in place from `p`. `cmd_id` is the leading
   u32 of the buffer; `buf`/`len` the send buffer. Rewrites only the
   four spoof-target cmd-ids and only when `len` matches the wire size.
   Returns 1 if a rewrite happened, 0 otherwise. Safe on NULL/short buf. */
int gbl_profile_rewrite_km(uint32_t cmd_id, uint8_t *buf, uint32_t len,
                           const struct gbl_mode2_profile *p);

/* SPSS ShareKeyMintInfo carries a packed
   { KmSetRotReqWire(44), KmSetBootStateReqWire(64), KmSetVbhReqWire(36) }.
   Rewrite all three sub-structs in place. `info`/`info_len` is the whole
   packed struct (>= 144 bytes). Returns 1 if rewritten, 0 otherwise. */
#define GBL_SPSS_INFO_LEN  144u
int gbl_profile_rewrite_spss(uint8_t *info, uint32_t info_len,
                             const struct gbl_mode2_profile *p);

/* Android bootconfig v4 trailer magic and sizes (match Bootconfig.c). */
#define GBL_BOOTCONFIG_MAGIC         "#BOOTCONFIG\n"
#define GBL_BOOTCONFIG_MAGIC_LEN     12u
#define GBL_BOOTCONFIG_TRAILER_LEN   20u

/* Scan [buf, buf + len) backwards for a valid checksummed #BOOTCONFIG\n
   trailer, rewrite `androidboot.vbmeta.digest=<64hex>` in place with
   lowercase hex of `p->vbh[0..32)` (same length; preserves bootconfig
   size), and update the 32-bit trailer checksum. Returns 1 if rewritten,
   0 otherwise. Safe on NULL/short/corrupt buffers. */
int gbl_profile_rewrite_bootconfig(uint8_t *buf, size_t len,
                                   const struct gbl_mode2_profile *p);

/* Extended bootconfig update for EbsHook: rewrites in place when
   `androidboot.vbmeta.digest=<64hex>` is present; when absent (e.g. when
   vbmeta sets VERIFICATION_DISABLED so libavb skips androidboot.* args)
   and `fdt_search_base`/`fdt_search_len` contains an FDT whose
   `/chosen/linux,initrd-end` matches `buf_phys_base + trailer_end_off`,
   appends `androidboot.vbmeta.digest=<64hex>\n` inside existing slack,
   updates the trailer size/checksum, and bumps `linux,initrd-end` in
   place (`*out_fdt_prop` receives its 8-byte pointer, or NULL on in-place
   rewrite). Returns 1 if updated, 0 otherwise without mutating either
   buffer on failure. */
int gbl_profile_update_bootconfig(uint8_t *buf, size_t len,
                                  const struct gbl_mode2_profile *p,
                                  uint64_t buf_phys_base,
                                  uint8_t *fdt_search_base,
                                  size_t fdt_search_len,
                                  uint8_t **out_fdt_prop);

#endif
