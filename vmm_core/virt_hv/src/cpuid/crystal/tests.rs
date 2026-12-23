// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::leaf;

/// The VMM's APIC timer's rate, which a stage A child's crystal takes.
const APIC_HZ: u64 = 200_000_000;

/// The TSC's rate in kHz that Linux takes from leaf 15h `leaf` (`native_calibrate_tsc`), in its
/// 32-bit arithmetic, which panics here where Linux's would wrap.
fn linux_tsc_khz([denominator, numerator, crystal_hz, _]: [u32; 4]) -> u32 {
    (crystal_hz / 1000).checked_mul(numerator).unwrap() / denominator
}

// Test: Give leaf 15h for the TSC that a crystal of 38.4 MHz gives at a ratio of 156/2, and for
//       those of 1 to 6 GHz that crystals of 19.2, 24, 25 and 38.4 MHz give at ratios whose
//       denominators are at most 4.
// Expected: a crystal of 200 MHz, at a ratio that keeps the TSC's rate exactly (1872/125 for the
//       first), which Linux reads as the same rate in kHz.
#[test]
fn keeps_the_tsc_of_real_crystals() {
    assert_eq!(leaf(APIC_HZ, 2_995_200_000), [125, 1872, 200_000_000, 0]);
    assert_eq!(linux_tsc_khz(leaf(APIC_HZ, 2_995_200_000)), 2_995_200);
    for crystal_hz in [19_200_000, 24_000_000, 25_000_000, 38_400_000] {
        let ratios = (1..=4).flat_map(|denominator| (1..1000).map(move |n| (n, denominator)));
        for (numerator, denominator) in ratios {
            let tsc_hz = crystal_hz * numerator / denominator;
            if crystal_hz * numerator % denominator != 0
                || !(1_000_000_000..=6_000_000_000).contains(&tsc_hz)
            {
                continue;
            }
            let [eax, ebx, ecx, _] = leaf(APIC_HZ, tsc_hz);
            assert_eq!(u64::from(ecx) * u64::from(ebx), tsc_hz * u64::from(eax));
            assert_eq!(u64::from(linux_tsc_khz([eax, ebx, ecx, 0])), tsc_hz / 1000);
        }
    }
}

// Test: Give leaf 15h for a TSC of 3,000,000,001 Hz, just past 15 times the crystal, and for one of
//       2,998,046,057 Hz, whose ratio to the crystal has no fraction within Linux's bound.
// Expected: the closest fractions whose numerators keep Linux's product within 32 bits: 15/1, not
//       30/2, and 16879/1126, which is 124 Hz off.
#[test]
fn rounds_to_the_closest_ratio() {
    assert_eq!(leaf(APIC_HZ, 3_000_000_001), [1, 15, 200_000_000, 0]);
    let [eax, ebx, ..] = leaf(APIC_HZ, 2_998_046_057);
    assert_eq!([eax, ebx], [1126, 16879]);
    assert_eq!(linux_tsc_khz(leaf(APIC_HZ, 2_998_046_057)), 2_998_046);
}

// Test: Give leaf 15h for an unknown TSC, and for crystals below 1 kHz and past 32 bits.
// Expected: zeros, which guests ignore.
#[test]
fn gives_nothing_without_a_ratio() {
    assert_eq!(leaf(APIC_HZ, 0), [0; 4]);
    assert_eq!(leaf(999, 3_000_000_000), [0; 4]);
    assert_eq!(leaf(1 << 32, 3_000_000_000), [0; 4]);
}
