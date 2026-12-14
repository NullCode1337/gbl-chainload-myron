#![cfg(feature = "host")]

use patch_engine::{dice_mode, PatchOutcome};

const STOCK: &[u8] = include_bytes!("../../../tests/images/pe/infiniti-EU-16.0.5.703.efi");

#[test]
fn both_bcc_paths_become_normal_and_reapply_is_stable() {
    let mut pe = STOCK.to_vec();
    assert_eq!(dice_mode::apply(&mut pe), PatchOutcome::Ok);
    let changed: Vec<_> = STOCK
        .chunks_exact(4)
        .zip(pe.chunks_exact(4))
        .filter_map(|(before, after)| {
            (before != after).then(|| {
                (
                    u32::from_le_bytes(before.try_into().unwrap()),
                    u32::from_le_bytes(after.try_into().unwrap()),
                )
            })
        })
        .collect();
    // Main mode selection becomes Normal. The dummy branch is removed,
    // making its mode write unconditional for both locked and unlocked ABLs.
    assert_eq!(changed.len(), 3);
    assert!(changed.contains(&(0x1a89_0108, 0x5280_0028)));
    assert!(changed.contains(&(0x3400_0068, 0xd503_201f)));
    assert!(changed.contains(&(0x5280_0048, 0x5280_0028)));
    let once = pe.clone();
    assert_eq!(dice_mode::apply(&mut pe), PatchOutcome::Ok);
    assert_eq!(pe, once);
}

#[test]
fn swapped_register_variant_becomes_normal_and_reapply_is_stable() {
    let mut pe = STOCK.to_vec();
    let replace_unique_word = |buf: &mut [u8], old: u32, new: u32| {
        let mut hits = Vec::new();
        for off in (0..buf.len().saturating_sub(3)).step_by(4) {
            if u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) == old {
                hits.push(off);
            }
        }
        assert_eq!(hits.len(), 1, "expected unique word {old:#010x}, found {}", hits.len());
        let off = hits[0];
        buf[off..off + 4].copy_from_slice(&new.to_le_bytes());
    };
    replace_unique_word(&mut pe, 0x1a8a_0548, 0x1a8b_0569); // cinc w8, w10, ne -> cinc w9, w11, ne
    replace_unique_word(&mut pe, 0x5280_0069, 0x5280_0068); // mov w9, #3 -> mov w8, #3
    replace_unique_word(&mut pe, 0x1a89_0108, 0x1a88_0128); // csel w8, w8, w9, eq -> csel w8, w9, w8, eq

    let before_variant_b = pe.clone();
    assert_eq!(dice_mode::apply(&mut pe), PatchOutcome::Ok);
    let changed: Vec<_> = before_variant_b
        .chunks_exact(4)
        .zip(pe.chunks_exact(4))
        .filter_map(|(before, after)| {
            (before != after).then(|| {
                (
                    u32::from_le_bytes(before.try_into().unwrap()),
                    u32::from_le_bytes(after.try_into().unwrap()),
                )
            })
        })
        .collect();
    assert_eq!(changed.len(), 3);
    assert!(changed.contains(&(0x1a88_0128, 0x5280_0028)));
    assert!(changed.contains(&(0x3400_0068, 0xd503_201f)));
    assert!(changed.contains(&(0x5280_0048, 0x5280_0028)));
    let once = pe.clone();
    assert_eq!(dice_mode::apply(&mut pe), PatchOutcome::Ok);
    assert_eq!(pe, once);
}

#[test]
fn missing_second_site_never_partially_patches() {
    let mut pe = STOCK.to_vec();
    let anchor = b"VB: Setting Dummy DICE params\n\0";
    let off = pe.windows(anchor.len()).position(|bytes| bytes == anchor).unwrap();
    pe[off] ^= 1;
    let original = pe.clone();
    assert_eq!(dice_mode::apply(&mut pe), PatchOutcome::Miss);
    assert_eq!(pe, original);
}
