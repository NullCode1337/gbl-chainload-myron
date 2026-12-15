/** @file EbsHook.c -- ExitBootServices hook for Mode-2 bootconfig digest rewrite.

    Qualcomm ABL writes `androidboot.vbmeta.digest=<64hex>` into the
    Android v4 `#BOOTCONFIG\n` trailer placed at the tail of the
    KernelBaseAddr + KernelSize reservation just before calling
    ShutdownUefiBootServices() -> gBS->ExitBootServices().

    When `gManifest.WantProfileSpoof` is active, HookedExitBootServices()
    rewrites `androidboot.vbmeta.digest=` in place to match the Mode-2
    profile's `vbh` (so `ro.boot.vbmeta.digest` in Android agrees with the
    attested `verifiedBootHash` in KeyMint) and updates the 32-bit
    bootconfig checksum.

    CRITICAL INVARIANT: HookedExitBootServices() must perform zero Boot
    Services calls, zero pool allocations, and zero console/LogFs prints
    so the caller's `MapKey` stays valid. `KernelBaseAddr` / `KernelSize`
    are read once during InstallEbsHook(). **/
#include <Uefi.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/GblLog.h>
#include <Library/GblPayloadLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>

#include "HookCommon.h"
#include "ProfileOverlay.h"
#include "ProfileRewrite.h"

#define GBL_BOOTCONFIG_SCAN_WINDOW  (2u * 1024u * 1024u)
#define GBL_BOOTCONFIG_MIN_KERNEL   (64u * 1024u)

STATIC EFI_EXIT_BOOT_SERVICES  gOrigExitBootServices = NULL;
STATIC BOOLEAN                 gEbsHooked            = FALSE;
STATIC BOOLEAN                 gBootconfigRewritten  = FALSE;
STATIC UINT64                  gKernelBase           = 0;
STATIC UINT64                  gKernelEndAddr        = 0;
STATIC UINTN                   gScanLen              = 0;

STATIC VOID
UpdateBootServicesCrc32 (VOID)
{
  if (gBS != NULL && gBS->CalculateCrc32 != NULL) {
    gBS->Hdr.CRC32 = 0;
    gBS->CalculateCrc32 ((VOID *)gBS, gBS->Hdr.HeaderSize, &gBS->Hdr.CRC32);
  }
}

STATIC EFI_STATUS EFIAPI
HookedExitBootServices (
  IN EFI_HANDLE  ImageHandle,
  IN UINTN       MapKey
  )
{
  EFI_EXIT_BOOT_SERVICES  Orig;

  Orig = gOrigExitBootServices;
  if (Orig == NULL) {
    return EFI_NOT_READY;
  }

  if (!gBootconfigRewritten &&
      gManifest.WantProfileSpoof &&
      gKernelEndAddr > (UINT64)gScanLen &&
      gScanLen > 0) {
    UINT8    *ScanBase;
    UINT8    *FdtBase;
    UINTN     FdtLen;
    UINT8    *FdtPropPtr;
    BOOLEAN   Rewrote;

    ScanBase   = (UINT8 *)(UINTN)(gKernelEndAddr - (UINT64)gScanLen);
    FdtBase    = (gKernelBase > 0 && (UINT64)(UINTN)ScanBase > gKernelBase)
                   ? (UINT8 *)(UINTN)gKernelBase
                   : NULL;
    FdtLen     = (FdtBase != NULL)
                   ? (UINTN)((UINT64)(UINTN)ScanBase - gKernelBase)
                   : 0;
    FdtPropPtr = NULL;
    Rewrote    = ProfileOverlay_RewriteBootconfig (
                   ScanBase, gScanLen, (UINT64)(UINTN)ScanBase,
                   FdtBase, FdtLen, &FdtPropPtr);
    if (Rewrote) {
      WriteBackDataCacheRange (ScanBase, gScanLen);
      if (FdtPropPtr != NULL) {
        WriteBackDataCacheRange (FdtPropPtr, 8);
      }
    }
    gBootconfigRewritten = TRUE;
  }

  return Orig (ImageHandle, MapKey);
}

EFI_STATUS
InstallEbsHook (VOID)
{
  EFI_STATUS  Status;
  UINT64      KernelBase;
  UINT64      KernelSize;
  UINTN       DataSize;
  EFI_TPL     OldTpl;

  if (gBS == NULL || gRT == NULL) {
    return EFI_NOT_READY;
  }
  if (gEbsHooked) {
    return EFI_SUCCESS;
  }

  KernelBase = 0;
  KernelSize = 0;
  DataSize = sizeof (KernelBase);
  Status = gRT->GetVariable (
                  L"KernelBaseAddr",
                  &gQcomTokenSpaceGuid,
                  NULL,
                  &DataSize,
                  &KernelBase
                  );
  if (EFI_ERROR (Status) || DataSize != sizeof (KernelBase) || KernelBase == 0) {
    GBL_INFO ("ebs-hook | KernelBaseAddr unavailable (%r) - continuing\n", Status);
    return EFI_NOT_FOUND;
  }

  DataSize = sizeof (KernelSize);
  Status = gRT->GetVariable (
                  L"KernelSize",
                  &gQcomTokenSpaceGuid,
                  NULL,
                  &DataSize,
                  &KernelSize
                  );
  if (EFI_ERROR (Status) ||
      DataSize != sizeof (KernelSize) ||
      KernelSize < (UINT64)GBL_BOOTCONFIG_MIN_KERNEL ||
      KernelBase > (MAX_UINT64 - KernelSize)) {
    GBL_INFO ("ebs-hook | KernelSize unavailable (%r) - continuing\n", Status);
    return EFI_NOT_FOUND;
  }

  gKernelBase          = KernelBase;
  gKernelEndAddr       = KernelBase + KernelSize;
  gScanLen             = (KernelSize < (UINT64)GBL_BOOTCONFIG_SCAN_WINDOW)
                           ? (UINTN)KernelSize
                           : GBL_BOOTCONFIG_SCAN_WINDOW;
  gBootconfigRewritten = FALSE;

  OldTpl                = gBS->RaiseTPL (TPL_HIGH_LEVEL);
  gOrigExitBootServices = gBS->ExitBootServices;
  gBS->ExitBootServices = HookedExitBootServices;
  UpdateBootServicesCrc32 ();
  gEbsHooked            = TRUE;
  gBS->RestoreTPL (OldTpl);

  GBL_INFO ("ebs-hook | installed (scan=0x%lx..0x%lx)\n",
            gKernelEndAddr - (UINT64)gScanLen, gKernelEndAddr);
  return EFI_SUCCESS;
}

VOID
UninstallEbsHook (VOID)
{
  EFI_TPL  OldTpl;

  if (!gEbsHooked || gBS == NULL || gOrigExitBootServices == NULL) {
    return;
  }

  OldTpl                = gBS->RaiseTPL (TPL_HIGH_LEVEL);
  gBS->ExitBootServices = gOrigExitBootServices;
  UpdateBootServicesCrc32 ();
  gOrigExitBootServices = NULL;
  gEbsHooked            = FALSE;
  gBootconfigRewritten  = FALSE;
  gKernelBase           = 0;
  gKernelEndAddr        = 0;
  gScanLen              = 0;
  gBS->RestoreTPL (OldTpl);
}
