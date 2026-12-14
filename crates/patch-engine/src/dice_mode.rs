//! Host ABL patch: make both BCC population paths use Normal DICE mode.
//!
//! The source has three choices in `PopulateBccParams` and a separate Debug
//! assignment in `SetDummyBccParams`. In the supported ABL PEs the former is
//! compiled as a conditional select, not a writable data table. Anchor each
//! site through its unique DEBUG string and validate the surrounding code;
//! refuse an unfamiliar build rather than changing an unrelated immediate.

use crate::internal::arm64_decode::find_adrp_add_targeting;
use crate::internal::pe_sections::is_pe_file_offset_in_executable_section;
use crate::internal::scan::{scan_for, ScanResult};
use crate::PatchOutcome;

const MAIN_LOG: &[u8] = b"VB: PopulateBccParams: Parameter receivedis NULL\0";
const DUMMY_LOG: &[u8] = b"VB: Setting Dummy DICE params\n\0";
const SELECT_MODE_A: u32 = 0x1a89_0108; // csel w8, w8, w9, eq
const CINC_A: u32 = 0x1a8a_0548; // cinc w8, w10, ne
const RECOVERY_A: u32 = 0x5280_0069; // mov w9, #3

const SELECT_MODE_B: u32 = 0x1a88_0128; // csel w8, w9, w8, eq (HyperOS 4 / newer Clang)
const CINC_B: u32 = 0x1a8b_0569; // cinc w9, w11, ne
const RECOVERY_B: u32 = 0x5280_0068; // mov w8, #3

const NORMAL_MODE: u32 = 0x5280_0028; // mov w8, #1
const DEBUG_MODE: u32 = 0x5280_0048; // mov w8, #2
const NOP: u32 = 0xd503_201f;

fn word(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn log_reference(buf: &[u8], text: &[u8]) -> Result<usize, PatchOutcome> {
    let (status, string) = scan_for(buf, text, None);
    match status {
        ScanResult::Found => {}
        ScanResult::Ambiguous => return Err(PatchOutcome::Ambiguous),
        _ => return Err(PatchOutcome::Miss),
    }
    let (status, reference) = find_adrp_add_targeting(buf, string, true);
    match status {
        ScanResult::Found => Ok(reference as usize),
        ScanResult::Ambiguous => Err(PatchOutcome::Ambiguous),
        _ => Err(PatchOutcome::Miss),
    }
}

fn main_site(buf: &[u8]) -> Result<usize, PatchOutcome> {
    let reference = log_reference(buf, MAIN_LOG)?;
    let start = reference.saturating_sub(0x200);
    let mut site = None;
    for off in (start..reference).step_by(4) {
        if off < 0x30
            || off + 20 > buf.len()
            || !is_pe_file_offset_in_executable_section(buf, off as u32, 4)
        {
            continue;
        }
        let w = word(buf, off);
        if !matches!(w, SELECT_MODE_A | SELECT_MODE_B | NORMAL_MODE) {
            continue;
        }
        // The select follows `cinc` + `mov #3` in either register-allocation
        // variant; the selected value is then stored into the BCC params global.
        // Instruction scheduling differs slightly between builds, hence bounded
        // windows.
        let before_has = |target: u32| (off - 0x30..off).step_by(4).any(|p| word(buf, p) == target);
        let has_a = before_has(CINC_A) && before_has(RECOVERY_A);
        let has_b = before_has(CINC_B) && before_has(RECOVERY_B);
        let valid_pair = (w == SELECT_MODE_A && has_a)
            || (w == SELECT_MODE_B && has_b)
            || (w == NORMAL_MODE && (has_a || has_b));
        if !valid_pair
            || !(off + 4..off + 20).step_by(4).any(|p| {
                let sw = word(buf, p);
                sw & 0xffc0_03ff == 0xb900_0128 // str w8, [x9, #imm]
            })
        {
            continue;
        }
        if site.replace(off).is_some() {
            return Err(PatchOutcome::Ambiguous);
        }
    }
    site.ok_or(PatchOutcome::Miss)
}

fn dummy_site(buf: &[u8]) -> Result<usize, PatchOutcome> {
    let reference = log_reference(buf, DUMMY_LOG)?;
    let end = (reference + 0x38).min(buf.len().saturating_sub(4));
    let mut site = None;
    for off in (reference + 8..end).step_by(4) {
        if off < 4 || off + 8 > buf.len()
            || !is_pe_file_offset_in_executable_section(buf, (off - 4) as u32, 12)
            || !matches!(word(buf, off), DEBUG_MODE | NORMAL_MODE)
            || !matches!(word(buf, off - 4), 0x3400_0068 | NOP)
            || word(buf, off + 4) != 0xb900_6268 // str w8, [x19,#0x60]
        {
            continue;
        }
        if site.replace(off).is_some() {
            return Err(PatchOutcome::Ambiguous);
        }
    }
    site.ok_or(PatchOutcome::Miss)
}

/// Patch both paths atomically, leaving unknown or ambiguous PEs unchanged.
/// The host ABL patch table applies this for every prepared image.
pub fn apply(buf: &mut [u8]) -> PatchOutcome {
    let main = match main_site(buf) {
        Ok(off) => off,
        Err(outcome) => return outcome,
    };
    let dummy = match dummy_site(buf) {
        Ok(off) => off,
        Err(outcome) => return outcome,
    };
    buf[main..main + 4].copy_from_slice(&NORMAL_MODE.to_le_bytes());
    // The dummy struct is memset to zero; its old CBZ skipped the mode
    // store when locked. Remove that guard so even the dummy path is Normal.
    buf[dummy - 4..dummy].copy_from_slice(&NOP.to_le_bytes());
    buf[dummy..dummy + 4].copy_from_slice(&NORMAL_MODE.to_le_bytes());
    PatchOutcome::Ok
}
