/* GblChainloadPkg/Library/GblPayloadLib/GblPayload.c
   Top-level public-API implementation. Glues LocateOverlayBytes +
   PayloadParse together. */
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/DebugLib.h>
#include <Library/GblLog.h>
#include <Library/GblPayloadLib.h>
#include "../../../crates/gblp1/include/gblp1_ffi.h"
#include "../../../crates/mode2-profile-core/include/mode2_profile_ffi.h"

EFI_STATUS LocateOverlayBytesEx(OUT VOID **Bytes, OUT UINTN *Size, OUT BOOLEAN *Owned);

/* Single firmware-wide engine manifest. Populated by GblPayload_LoadManifest
   from BootFlow once per boot; consumed by ProtocolHookLib hook bodies and
   the BootFlow mode-2 gate. Defaults to all-zero (effective mode-0). */
struct GblManifest gManifest = {0};

STATIC struct {
  BOOLEAN                         Valid;
  EFI_STATUS                      LocateStatus;
  VOID                           *Bytes;
  UINTN                           Size;
  BOOLEAN                         Owned;
  enum gbl_payload_status         ScanStatus;
  struct gbl_payload_scan_result  Parsed;
} gOverlayCache = {0};

STATIC EFI_STATUS
EnsureOverlayCached (VOID)
{
  if (!gOverlayCache.Valid) {
    ZeroMem (&gOverlayCache, sizeof (gOverlayCache));
    gOverlayCache.ScanStatus = GBL_PAYLOAD_BAD_MAGIC;
    gOverlayCache.LocateStatus = LocateOverlayBytesEx (
                                   &gOverlayCache.Bytes,
                                   &gOverlayCache.Size,
                                   &gOverlayCache.Owned
                                   );
    if (!EFI_ERROR (gOverlayCache.LocateStatus)) {
      gOverlayCache.ScanStatus = gbl_payload_scan_all (
                                   (CONST UINT8 *)gOverlayCache.Bytes,
                                   gOverlayCache.Size,
                                   &gOverlayCache.Parsed
                                   );
    }
    gOverlayCache.Valid = TRUE;
  }
  return gOverlayCache.LocateStatus;
}

VOID EFIAPI
GblPayload_ReleaseCache (VOID)
{
  if (gOverlayCache.Owned && gOverlayCache.Bytes != NULL) {
    FreePool (gOverlayCache.Bytes);
  }
  ZeroMem (&gOverlayCache, sizeof (gOverlayCache));
}

EFI_STATUS EFIAPI
GblPayload_LoadCachedAbl (IN EFI_HANDLE ImageHandle,
                          OUT VOID **Pe, OUT UINT32 *PeSize) {
  (VOID)ImageHandle;
  EFI_STATUS Status = EnsureOverlayCached ();
  if (EFI_ERROR (Status)) {
    GBL_INFO("gbl-payload: cannot locate overlay bytes (%r)\n", Status);
    return Status;
  }

  if (gOverlayCache.ScanStatus != GBL_PAYLOAD_OK) {
    GBL_INFO("gbl-payload: parse status=%d\n", (int)gOverlayCache.ScanStatus);
    return EFI_LOAD_ERROR;
  }

  if (!gOverlayCache.Parsed.has_cached_abl ||
      gOverlayCache.Parsed.cached_abl == NULL ||
      gOverlayCache.Parsed.cached_abl_size == 0) {
    GBL_INFO("gbl-payload: no cached_abl entry in container\n");
    return EFI_NOT_FOUND;
  }

  VOID *Copy = AllocatePool (gOverlayCache.Parsed.cached_abl_size);
  if (!Copy) return EFI_OUT_OF_RESOURCES;
  CopyMem (Copy, gOverlayCache.Parsed.cached_abl,
           gOverlayCache.Parsed.cached_abl_size);

  *Pe = Copy;
  *PeSize = (UINT32)gOverlayCache.Parsed.cached_abl_size;
  return EFI_SUCCESS;
}

VOID EFIAPI
GblPayload_LogProvenance (IN EFI_HANDLE ImageHandle) {
  (VOID)ImageHandle;
  /* For v1, log only the source. Walking source_meta is optional and
     can land in a follow-up if we want richer provenance. */
  GBL_INFO("gbl-payload: LogProvenance hook (source-meta walk: not yet wired)\n");
}

EFI_STATUS EFIAPI
GblPayload_LoadMode2Profile (IN  EFI_HANDLE                ImageHandle,
                             OUT struct gbl_mode2_profile *Profile) {
  (VOID)ImageHandle;
  if (Profile == NULL) return EFI_INVALID_PARAMETER;

  EFI_STATUS Status = EnsureOverlayCached ();
  if (EFI_ERROR (Status)) {
    GBL_INFO("gbl-payload: mode2 — no overlay bytes (%r)\n", Status);
    return EFI_NOT_FOUND;
  }

  if (gOverlayCache.ScanStatus == GBL_PAYLOAD_BAD_MAGIC) {
    GBL_INFO("gbl-payload: mode2 — no GBLP1 magic in overlay\n");
    return EFI_NOT_FOUND;
  }
  if (gOverlayCache.ScanStatus != GBL_PAYLOAD_OK) {
    GBL_INFO("gbl-payload: mode2 — container invalid (status=%d)\n",
             (int)gOverlayCache.ScanStatus);
    return EFI_LOAD_ERROR;
  }
  if (!gOverlayCache.Parsed.has_mode2_profile) {
    GBL_INFO("gbl-payload: mode2 — no 0x0010 entry in container\n");
    return EFI_NOT_FOUND;
  }

  enum gbl_m2p_status MS =
      gbl_mode2_profile_parse (gOverlayCache.Parsed.mode2_profile,
                               gOverlayCache.Parsed.mode2_profile_size,
                               Profile);
  if (MS != GBL_M2P_OK) {
    GBL_INFO("gbl-payload: mode2 — profile invalid (status=%d)\n", (int)MS);
    return EFI_LOAD_ERROR;
  }
  GBL_INFO("gbl-payload: mode2 — profile loaded (ver=%u color=%u)\n",
           Profile->version, Profile->color);
  return EFI_SUCCESS;
}

EFI_STATUS EFIAPI
GblPayload_LoadManifest (IN  EFI_HANDLE          ImageHandle,
                         OUT struct GblManifest *Manifest) {
  (VOID)ImageHandle;
  if (Manifest == NULL) return EFI_INVALID_PARAMETER;

  /* Default: all-FALSE (safe mode-0). Set first so every error path
     leaves the caller with a defined, all-zero manifest. */
  Manifest->WantFakelockHook = FALSE;
  Manifest->WantProfileSpoof = FALSE;

  EFI_STATUS Status = EnsureOverlayCached ();
  if (EFI_ERROR (Status)) {
    GBL_INFO("gbl-payload: manifest — no overlay bytes (%r)\n", Status);
    return EFI_NOT_FOUND;
  }

  if (gOverlayCache.ScanStatus == GBL_PAYLOAD_BAD_MAGIC) {
    GBL_INFO("gbl-payload: manifest — no GBLP1 magic in overlay\n");
    return EFI_NOT_FOUND;
  }
  if (gOverlayCache.ScanStatus != GBL_PAYLOAD_OK) {
    GBL_INFO("gbl-payload: manifest — container invalid (status=%d)\n",
             (int)gOverlayCache.ScanStatus);
    return EFI_LOAD_ERROR;
  }
  if (gOverlayCache.Parsed.manifest_status != GBL_PAYLOAD_OK) {
    GBL_INFO("gbl-payload: manifest — invalid (status=%d)\n",
             (int)gOverlayCache.Parsed.manifest_status);
    return EFI_LOAD_ERROR;
  }

  if (!gOverlayCache.Parsed.has_manifest) {
    /* Container valid, but no 0x0020 entry. Forward-compat: old GBLP1
       overlays predate the manifest type; treat absence as the safe
       all-zero default (mode-0 / pure observation). */
    GBL_INFO("gbl-payload: manifest — absent; defaulting all caps to 0\n");
    return EFI_SUCCESS;
  }

  Manifest->WantFakelockHook =
      (gOverlayCache.Parsed.manifest.cap_bits & GBLP1_MANIFEST_BIT_FAKELOCK_HOOK) ? TRUE : FALSE;
  Manifest->WantProfileSpoof =
      (gOverlayCache.Parsed.manifest.cap_bits & GBLP1_MANIFEST_BIT_PROFILE_SPOOF) ? TRUE : FALSE;

  GBL_INFO("gbl-payload: manifest — loaded (caps=0x%04x fakelock=%u spoof=%u)\n",
           (UINT32)gOverlayCache.Parsed.manifest.cap_bits,
           (UINT32)Manifest->WantFakelockHook,
           (UINT32)Manifest->WantProfileSpoof);
  return EFI_SUCCESS;
}
