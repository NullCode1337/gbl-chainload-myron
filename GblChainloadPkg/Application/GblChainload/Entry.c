/** @file Entry.c — gbl-chainload entry point.
    Single dispatcher; hook behavior is driven by the GBLP1 manifest loaded
    by BootFlow at chain-load time, not by compile-time flags. AUTO / DEBUG /
    VERBOSE remain orthogonal build flags affecting only host-interaction
    surface and screen-print verbosity. **/

#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/DebugLib.h>
#include <Library/GblLog.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/PrintLib.h>
#include <Library/DeviceInfo.h>
#include <Library/PartitionTableUpdate.h>
#include <Library/LoadFVLib.h>
#include <Library/LogFsLib.h>
#include <Library/Recovery.h>
#include <Library/ShutdownServices.h>
#include <Library/KeyPad.h>
#include <Library/GblPayloadLib.h>

EFI_STATUS FastbootInitialize (VOID);
EFI_STATUS EFIAPI BootFlowChainLoad (VOID);

#ifndef GBL_AUTO
# define GBL_AUTO 0
#endif
#ifndef GBL_DEBUG
# define GBL_DEBUG 0
#endif
#ifndef GBL_VERBOSE
# define GBL_VERBOSE 0
#endif

#ifndef GBL_CHAINLOAD_VERSION
#error "GBL_CHAINLOAD_VERSION must be defined by the build (VERSION file)"
#endif

#if (GBL_AUTO == 1) || (GBL_DEBUG == 1)
# define KEY_WINDOW_MS  3000
#else
# define KEY_WINDOW_MS  750
#endif

/*
 * Screen output is gated by GBL_DEBUG.
 * logfs/EFI_DEBUG always emit regardless of this flag.
 */
#if (GBL_DEBUG == 1)
# define SCR_PRINT(...)  Print (__VA_ARGS__)
#else
# define SCR_PRINT(...)  do {} while (0)
#endif

typedef enum { GblKeyNone, GblKeyVolDown, GblKeyVolUp } GBL_KEY_ACTION;

STATIC GBL_KEY_ACTION
PollBootKey (VOID)
{
  UINT32         ScanCode = SCAN_NULL;
  EFI_INPUT_KEY  Key;
  EFI_STATUS     Status;

  /* Prefer SimpleTextInputEx (GetKeyPress) first to catch keys already held
     during power-on on Qualcomm KeypadDxe, then drain ConIn->ReadKeyStroke. */
  Status = GetKeyPress (&ScanCode);
  if (!EFI_ERROR (Status)) {
    if (ScanCode == SCAN_UP) {
      return GblKeyVolUp;
    }
    if (ScanCode == SCAN_DOWN) {
      return GblKeyVolDown;
    }
  }

  if (gST != NULL && gST->ConIn != NULL) {
    Status = gST->ConIn->ReadKeyStroke (gST->ConIn, &Key);
    if (!EFI_ERROR (Status)) {
      if (Key.ScanCode == SCAN_UP) {
        return GblKeyVolUp;
      }
      if (Key.ScanCode == SCAN_DOWN) {
        return GblKeyVolDown;
      }
    }
  }

  return GblKeyNone;
}

STATIC GBL_KEY_ACTION
WaitForBootInterrupt (
  IN UINT32 TimeoutMs
  )
{
  EFI_STATUS      Status;
  EFI_EVENT       PollTimer = NULL;
  EFI_EVENT       WaitList[2];
  UINTN           WaitCount = 0;
  UINTN           EventIndex;
  UINT32          ElapsedMs = 0;
  GBL_KEY_ACTION  KeyDetected;
  CONST UINT32    PollIntervalMs = 50;

  /* Immediate poll catches VolUp/VolDown held from power-on in 0 ms. */
  KeyDetected = PollBootKey ();
  if (KeyDetected != GblKeyNone || TimeoutMs == 0) {
    return KeyDetected;
  }

  Status = gBS->CreateEvent (EVT_TIMER, TPL_CALLBACK, NULL, NULL, &PollTimer);
  if (EFI_ERROR (Status)) {
    return PollBootKey ();
  }

  Status = gBS->SetTimer (PollTimer, TimerPeriodic,
                          (UINT64)PollIntervalMs * 10000);
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (PollTimer);
    return PollBootKey ();
  }

  if (gST != NULL && gST->ConIn != NULL && gST->ConIn->WaitForKey != NULL) {
    WaitList[WaitCount++] = gST->ConIn->WaitForKey;
  }
  WaitList[WaitCount++] = PollTimer;

  while (ElapsedMs < TimeoutMs) {
    Status = gBS->WaitForEvent (WaitCount, WaitList, &EventIndex);
    if (EFI_ERROR (Status)) {
      break;
    }
    KeyDetected = PollBootKey ();
    if (KeyDetected != GblKeyNone) {
      break;
    }
    if (WaitList[EventIndex] == PollTimer) {
      ElapsedMs += PollIntervalMs;
    }
  }

  gBS->SetTimer (PollTimer, TimerCancel, 0);
  gBS->CloseEvent (PollTimer);
  return KeyDetected;
}

STATIC BOOLEAN     gPartitionsInitialized = FALSE;
STATIC BOOLEAN     gFastbootInitDone      = FALSE;
STATIC EFI_HANDLE  gSavedImageHandle      = NULL;

VOID
EFIAPI
GblEnsurePartitionInit (VOID)
{
  if (!gPartitionsInitialized) {
    EnumeratePartitions ();
    UpdatePartitionEntries ();
    gPartitionsInitialized = TRUE;
  }
}

STATIC VOID
EnsureFastbootInit (VOID)
{
  if (!gFastbootInitDone) {
    DeviceInfoInit ();
    GblEnsurePartitionInit ();
    LoadDriversFromCurrentFv (gSavedImageHandle);
    gFastbootInitDone = TRUE;
  }
}

STATIC VOID
CommonEarlyInit (
  IN EFI_HANDLE  ImageHandle
  )
{
  gSavedImageHandle = ImageHandle;

  GBL_INFO ("gbl-chainload %a build=%a auto=%d debug=%d verbose=%d (%a %a)\n",
            GBL_CHAINLOAD_VERSION,
            GBL_BUILD_NAME,
            (int)GBL_AUTO, (int)GBL_DEBUG, (int)GBL_VERBOSE,
            __DATE__, __TIME__);

#if (GBL_DEBUG == 1) || (GBL_VERBOSE == 1)
  {
    EFI_STATUS Status = LogFsInit ();
    if (Status == EFI_NOT_FOUND) {
      /* Always show fatal/recovery messages even with GBL_DEBUG=0. */
      Print (L"!!! LOGFS PARTITION NOT FOUND - LOGGING TO CONSOLE ONLY !!!\n");
    }
  }
#endif
}

STATIC VOID
EnterFastboot (VOID)
{
  EFI_STATUS Status;

  SCR_PRINT (L"gbl-chainload: entering FastbootLib\n");
  EnsureFastbootInit ();
  LogFsClose ();

  Status = FastbootInitialize ();
  if (EFI_ERROR (Status)) {
    /* Fatal: always show even in DEBUG=0. */
    Print (L"FATAL — FastbootInitialize returned %r (dead-end)\n", Status);
  }
}

STATIC VOID
TryChainLoad (VOID)
{
  EFI_STATUS Status;

  SCR_PRINT (L"gbl-chainload: chain-loading patched ABL\n");

  Status = BootFlowChainLoad ();

  /* On return, BootFlow already logged. Fall through to fastboot as recovery. */
  SCR_PRINT (L"gbl-chainload: BootFlow returned %r — falling to fastboot\n",
             Status);
}

EFI_STATUS
EFIAPI
GblChainloadEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  GBL_KEY_ACTION Key;

  CommonEarlyInit (ImageHandle);

#if (GBL_AUTO == 0)
  if (GblPayload_HasStagedBuffer ()) {
    SCR_PRINT (L"Staged oem boot-efi payload detected: chain-loading immediately\n");
    Key = GblKeyNone;
  } else {
    SCR_PRINT (L"Hold VolUp/VolDown within %ums to enter FastbootLib; "
               L"timeout chain-loads silently.\n",
               KEY_WINDOW_MS);
    Key = WaitForBootInterrupt (KEY_WINDOW_MS);
  }
#else
  SCR_PRINT (L"Hold VolUp within %ums to chain-load patched ABL immediately; "
             L"VolDown or timeout enters FastbootLib (await `oem escape`).\n",
             KEY_WINDOW_MS);
  Key = WaitForBootInterrupt (KEY_WINDOW_MS);
#endif

#if (GBL_AUTO == 0)
  /*
   * Production default: timeout chain-loads silently.
   * VolUp or VolDown enters FastbootLib (VolDown is safe-mode escape).
   */
  if (Key == GblKeyVolUp || Key == GblKeyVolDown) {
    SCR_PRINT ((Key == GblKeyVolDown)
                 ? L"VolDown safe-mode escape: entering FastbootLib\n"
                 : L"VolUp escape: entering FastbootLib\n");
    EnterFastboot ();
  } else {
    TryChainLoad ();
    /*
     * If chain-load returns (shouldn't happen on success), fall through
     * to FastbootLib as recovery surface.
     */
    EnterFastboot ();
  }
#else
  /*
   * Host-gated (GBL_AUTO=1): timeout or VolDown enters fastboot, awaiting `oem escape`.
   * VolUp forces immediate chain-load without waiting for host.
   */
  if (Key == GblKeyVolUp) {
    SCR_PRINT (L"VolUp escape: chain-loading patched ABL\n");
    TryChainLoad ();
    /* If chainload returns, fall through to fastboot. */
  } else if (Key == GblKeyVolDown) {
    SCR_PRINT (L"VolDown escape: entering FastbootLib\n");
  }
  EnterFastboot ();
#endif

  /* Spin forever — fastboot enters its own event loop, but if it returns... */
  while (TRUE) {
    gBS->Stall (1000000);
  }

  return EFI_SUCCESS;
}
