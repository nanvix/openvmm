// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Leaf 15h, the TSC's ratio to the core crystal clock and the crystal's rate, for a child whose
//! APIC timer counts at a rate that the VMM chooses. Guests such as Linux take the crystal's rate
//! as the APIC timer's, and then don't measure the timer (`native_calibrate_tsc`), so the crystal
//! that the child sees has to be its timer's clock, and the ratio has to keep the TSC's rate.

#[cfg(test)]
mod tests;

/// Leaf 15h for a crystal that counts at `crystal_hz` and a TSC that counts at `tsc_hz`: EAX and
/// EBX, the denominator and numerator of the TSC's ratio to the crystal, and ECX, the crystal's
/// rate. The ratio is the fraction closest to `tsc_hz / crystal_hz` whose numerator keeps Linux's
/// product of it and the crystal's rate in kHz within 32 bits, with the smallest denominator of the
/// fractions as close. For a crystal of 200 MHz, the bound is 21,474, and the fraction is exact for
/// the TSCs of real crystals, of 19.2, 24, 25 or 38.4 MHz, at the ratios that processors report.
/// The leaf is zeros, which guests ignore, where no such fraction is above zero, or the crystal's
/// rate doesn't fit ECX.
pub(crate) fn leaf(crystal_hz: u64, tsc_hz: u64) -> [u32; 4] {
    let Ok(crystal) = u32::try_from(crystal_hz) else {
        return [0; 4];
    };
    match ratio(crystal, tsc_hz) {
        Some((numerator, denominator)) => [denominator, numerator, crystal, 0],
        None => [0; 4],
    }
}

/// The numerator and denominator of [`leaf`]'s ratio, if any is above zero.
fn ratio(crystal_hz: u32, tsc_hz: u64) -> Option<(u32, u32)> {
    let crystal_khz = crystal_hz / 1000;
    if crystal_khz == 0 {
        return None;
    }
    let max = u32::MAX / crystal_khz;
    let (tsc, crystal) = (u128::from(tsc_hz), u128::from(crystal_hz));
    // How far `numerator / denominator` is from the TSC's ratio, times the crystal's rate and the
    // denominator: at most half the crystal's rate, since the numerator is rounded.
    let error = |(numerator, denominator): (u32, u32)| {
        (tsc * u128::from(denominator)).abs_diff(u128::from(numerator) * crystal)
    };
    // The denominators stop at the numerator's bound too, which a TSC at least as fast as the
    // crystal reaches first.
    (1..=max)
        .map_while(|denominator| {
            let numerator = (tsc * u128::from(denominator) + crystal / 2) / crystal;
            let numerator = u32::try_from(numerator).ok().filter(|&n| n <= max)?;
            Some((numerator, denominator))
        })
        .filter(|&(numerator, _)| numerator != 0)
        .min_by(|&a, &b| (error(a) * u128::from(b.1)).cmp(&(error(b) * u128::from(a.1))))
}
