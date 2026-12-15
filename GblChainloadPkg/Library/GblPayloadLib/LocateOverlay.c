/* GblChainloadPkg/Library/GblPayloadLib/LocateOverlay.c
   Decision: prefer staged-buffer config table (test path) over EFISP
   raw read (production path). */
#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/DebugLib.h>
#include <Library/GblLog.h>

#include "../../../tools/shared/gbl_staged_buffer.h"

EFI_GUID gGblStagedBufferGuid = GBL_STAGED_BUFFER_GUID;

EFI_STATUS ReadEfispRawBytes(VOID **OutBytes, UINTN *OutSize); /* in EfispBlockIo.c — lands in T2.5 */

STATIC CONST GBL_STAGED_BUFFER_TABLE *
FindStagedBufferTable (VOID)
{
  for (UINTN I = 0; I < gST->NumberOfTableEntries; I++) {
    if (CompareGuid(&gST->ConfigurationTable[I].VendorGuid,
                    &gGblStagedBufferGuid)) {
      CONST GBL_STAGED_BUFFER_TABLE *T = gST->ConfigurationTable[I].VendorTable;
      if (T != NULL &&
          T->Magic == GBL_STAGED_BUFFER_MAGIC &&
          T->Version == GBL_STAGED_BUFFER_VERSION) {
        return T;
      }
    }
  }
  return NULL;
}

BOOLEAN EFIAPI
GblPayload_HasStagedBuffer (VOID)
{
  return FindStagedBufferTable () != NULL;
}

EFI_STATUS
LocateOverlayBytesEx (
  OUT VOID     **Bytes,
  OUT UINTN     *Size,
  OUT BOOLEAN   *Owned
  )
{
  CONST GBL_STAGED_BUFFER_TABLE *T;

  if (Owned != NULL) {
    *Owned = FALSE;
  }

  T = FindStagedBufferTable ();
  if (T != NULL) {
    *Bytes = (VOID *)(UINTN)T->Base;
    *Size  = T->Size;
    GBL_INFO("gbl-payload: source=staged-buffer base=0x%lx size=%u\n",
             (UINT64)T->Base, (UINT32)T->Size);
    return EFI_SUCCESS;
  }
  GBL_INFO("gbl-payload: source=efisp-blockio (no staged-buffer table)\n");
  EFI_STATUS Status = ReadEfispRawBytes(Bytes, Size);
  if (!EFI_ERROR (Status) && Owned != NULL) {
    *Owned = TRUE;
  }
  return Status;
}

EFI_STATUS
LocateOverlayBytes (OUT VOID **Bytes, OUT UINTN *Size)
{
  BOOLEAN Owned = FALSE;
  return LocateOverlayBytesEx (Bytes, Size, &Owned);
}
