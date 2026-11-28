//! CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320), the checksum the
//! loader uses for the payload.

const POLY: u32 = 0xEDB8_8320;

/// One byte, one bit at a time: the same algorithm as boot/boot.S.
pub const fn step_bitwise(mut c: u32, b: u8) -> u32 {
    c ^= b as u32;
    let mut i = 0;
    while i < 8 {
        c = (c >> 1) ^ (POLY & (c & 1).wrapping_neg());
        i += 1;
    }
    c
}

const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = step_bitwise(0, i as u8);
        i += 1;
    }
    t
}

static TABLE: [u32; 256] = make_table();

/// One byte with the 256-entry table.
pub fn step_table(c: u32, b: u8) -> u32 {
    TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8)
}

/// CRC-32 bit by bit.
pub fn bitwise(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |c, &b| step_bitwise(c, b))
}

/// CRC-32 with the table.
pub fn table(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |c, &b| step_table(c, b))
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_value() {
        assert_eq!(super::bitwise(b"123456789"), 0xCBF4_3926);
        assert_eq!(super::table(b"123456789"), 0xCBF4_3926);
        assert_eq!(super::table(b""), 0);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// The table step equals the bitwise step for every state and byte.
    /// Both CRCs are folds of their step over the same bytes, so this
    /// makes `table(d) == bitwise(d)` for inputs of every length.
    #[kani::proof]
    fn table_step_is_bitwise_step() {
        let c: u32 = kani::any();
        let b: u8 = kani::any();
        assert_eq!(step_table(c, b), step_bitwise(c, b));
    }

    /// The whole functions agree too, on arbitrary inputs up to 4 bytes.
    #[kani::proof]
    #[kani::unwind(10)]
    fn table_is_bitwise() {
        let d: [u8; 4] = kani::any();
        let n: usize = kani::any_where(|n| *n <= 4);
        assert_eq!(table(&d[..n]), bitwise(&d[..n]));
    }
}
