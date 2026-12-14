/** @file CachedPeGate.h — PE32+/ARM64 sanity validation for cached ABLs.
    Rejects truncated or non-ARM64-PE32+ payloads before LoadImage without
    pinning device/version-specific SHA-256 hashes. **/
#ifndef GBL_CACHED_PE_GATE_H_
#define GBL_CACHED_PE_GATE_H_

#include <Uefi.h>

#define GBL_CACHED_PE_MIN_SIZE   0x100u
#define GBL_CACHED_PE_MAX_SIZE   (16u * 1024u * 1024u)
#define GBL_PE_MACHINE_ARM64     0xAA64u
#define GBL_PE32PLUS_OPT_MAGIC   0x020Bu

STATIC INLINE UINT16
CachedPeReadU16 (
  IN CONST UINT8  *Buf,
  IN UINTN         Offset
  )
{
  return (UINT16)Buf[Offset] | ((UINT16)Buf[Offset + 1] << 8);
}

STATIC INLINE UINT32
CachedPeReadU32 (
  IN CONST UINT8  *Buf,
  IN UINTN         Offset
  )
{
  return (UINT32)Buf[Offset]
       | ((UINT32)Buf[Offset + 1] << 8)
       | ((UINT32)Buf[Offset + 2] << 16)
       | ((UINT32)Buf[Offset + 3] << 24);
}

STATIC EFI_STATUS
CachedPeGate_Validate (
  IN CONST VOID  *Pe,
  IN UINT32       PeSize
  )
{
  CONST UINT8  *B;
  UINT32        Lfanew;
  UINT16        Machine;
  UINT16        OptSize;
  UINT16        OptMagic;
  UINT32        EntryRva;
  UINT32        SizeOfImage;

  if (Pe == NULL || PeSize < GBL_CACHED_PE_MIN_SIZE || PeSize > GBL_CACHED_PE_MAX_SIZE) {
    return EFI_INVALID_PARAMETER;
  }

  B = (CONST UINT8 *)Pe;
  if (B[0] != 'M' || B[1] != 'Z') {
    return EFI_UNSUPPORTED;
  }

  Lfanew = CachedPeReadU32 (B, 0x3Cu);
  if ((Lfanew & 0x3u) != 0 || Lfanew < 0x40u || Lfanew > (PeSize - 0x40u)) {
    return EFI_UNSUPPORTED;
  }

  if (B[Lfanew] != 'P' || B[Lfanew + 1] != 'E' ||
      B[Lfanew + 2] != 0 || B[Lfanew + 3] != 0) {
    return EFI_UNSUPPORTED;
  }

  Machine = CachedPeReadU16 (B, Lfanew + 4u);
  if (Machine != GBL_PE_MACHINE_ARM64) {
    return EFI_UNSUPPORTED;
  }

  OptSize = CachedPeReadU16 (B, Lfanew + 20u);
  if (OptSize < 0x70u || (UINT64)Lfanew + 24u + (UINT64)OptSize > (UINT64)PeSize) {
    return EFI_UNSUPPORTED;
  }

  OptMagic = CachedPeReadU16 (B, Lfanew + 24u);
  if (OptMagic != GBL_PE32PLUS_OPT_MAGIC) {
    return EFI_UNSUPPORTED;
  }

  EntryRva    = CachedPeReadU32 (B, Lfanew + 24u + 16u);
  SizeOfImage = CachedPeReadU32 (B, Lfanew + 24u + 56u);
  if (EntryRva == 0 || SizeOfImage == 0 || EntryRva >= SizeOfImage) {
    return EFI_UNSUPPORTED;
  }

  return EFI_SUCCESS;
}

#endif /* GBL_CACHED_PE_GATE_H_ */
