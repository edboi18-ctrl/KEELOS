//! Reading the HPET main counter through 32-bit halves (IA-PC HPET
//! Specification 1.0a, section 2.4.7). The register access is in
//! `keel_hal::time`; the combining rule is here so host tests cover it.

/// Combines the halves of a running 64-bit counter read by `high` and
/// `low`: high, low, high again, repeated until both high reads agree
/// (section 2.4.7's multiple read). The counter only counts up, so equal
/// high halves before and after the low read mean no carry reached the high
/// half in between, and the low half read belongs with that high half.
pub fn read_split_counter(mut high: impl FnMut() -> u32, mut low: impl FnMut() -> u32) -> u64 {
    loop {
        let before = high();
        let low = low();
        if high() == before {
            return (u64::from(before) << 32) | u64::from(low);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_split_counter;
    use core::cell::Cell;

    /// Reads a counter that advances by `step` at every half read, as a
    /// running HPET does between register reads.
    fn split_reads(start: u64, step: u64) -> u64 {
        let counter = Cell::new(start);
        let read = |shift: u32| {
            let value = counter.get();
            counter.set(value + step);
            (value >> shift) as u32
        };
        read_split_counter(|| read(32), || read(0))
    }

    #[test]
    fn a_carry_between_the_halves_is_retried() {
        // The low half rolls over during the read. Combining the high half
        // read before the carry with the low half read after it would give
        // 0x0_0000_0000, 2^32 behind; the other order would be 2^32 ahead.
        let start = 0x0000_0000_FFFF_FFFF;
        let value = split_reads(start, 1);
        assert!((start..start + 16).contains(&value), "{value:#x}");
    }

    #[test]
    fn a_value_far_from_a_carry_is_read_once() {
        let start = 0x0000_0007_1234_5678;
        assert_eq!(split_reads(start, 1), start + 1);
    }

    #[test]
    fn consecutive_reads_across_a_carry_never_go_back() {
        // One running counter, read again and again across a carry, at
        // several speeds: every value must lie between the counter before
        // and after its read, so none goes back.
        for step in [1, 2, 3, 255, 1 << 20] {
            let counter = Cell::new(0xFFFF_0000u64);
            let read = |shift: u32| {
                let value = counter.get();
                counter.set(value + step);
                (value >> shift) as u32
            };
            let mut last = 0;
            while counter.get() < 0x1_0001_0000 {
                let before = counter.get();
                let value = read_split_counter(|| read(32), || read(0));
                assert!(
                    value >= before && value < counter.get() && value >= last,
                    "step {step}: {before:#x} -> {value:#x}"
                );
                last = value;
            }
        }
    }
}
