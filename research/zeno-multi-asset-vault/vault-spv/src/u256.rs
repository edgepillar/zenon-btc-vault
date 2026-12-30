use core::cmp::Ordering;

/// An unsigned 256-bit integer for targets and chain work.
///
/// The limbs are little-endian. The arithmetic follows Bitcoin Core's
/// `arith_uint256` where the two meet: compact encoding, block proof and
/// the retarget product.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct U256([u64; 4]);

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for limb in (0..4).rev() {
            match self.0[limb].cmp(&other.0[limb]) {
                Ordering::Equal => continue,
                unequal => return unequal,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl U256 {
    pub const ZERO: Self = Self([0; 4]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    pub const fn from_u64(value: u64) -> Self {
        Self([value, 0, 0, 0])
    }

    pub(crate) const fn from_limbs(limbs: [u64; 4]) -> Self {
        Self(limbs)
    }

    /// Reads a big-endian number, the order the Zeno `u256` type uses.
    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0; 4];
        for (index, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            limbs[3 - index] = u64::from_be_bytes(*chunk);
        }
        Self(limbs)
    }

    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (index, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            chunk.copy_from_slice(&self.0[3 - index].to_be_bytes());
        }
        bytes
    }

    /// Reads a hash in Bitcoin's internal byte order as a number.
    pub fn from_le_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0; 4];
        for (index, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            limbs[index] = u64::from_le_bytes(*chunk);
        }
        Self(limbs)
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    #[cfg(not(feature = "lean"))]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let mut limbs = [0; 4];
        let mut carry = false;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let (sum, first) = self.0[index].overflowing_add(other.0[index]);
            let (sum, second) = sum.overflowing_add(u64::from(carry));
            *limb = sum;
            carry = first || second;
        }
        (!carry).then_some(Self(limbs))
    }

    /// The same without a loop.
    #[cfg(feature = "lean")]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        let add = |index: usize, carry: bool| {
            let (sum, first) = self.0[index].overflowing_add(other.0[index]);
            let (sum, second) = sum.overflowing_add(u64::from(carry));
            (sum, first | second)
        };
        let (first, carry) = add(0, false);
        let (second, carry) = add(1, carry);
        let (third, carry) = add(2, carry);
        let (fourth, carry) = add(3, carry);
        (!carry).then_some(Self([first, second, third, fourth]))
    }

    fn wrapping_sub(self, other: Self) -> Self {
        let mut limbs = [0; 4];
        let mut borrow = false;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let (difference, first) = self.0[index].overflowing_sub(other.0[index]);
            let (difference, second) = difference.overflowing_sub(u64::from(borrow));
            *limb = difference;
            borrow = first || second;
        }
        Self(limbs)
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        (self >= other).then(|| self.wrapping_sub(other))
    }

    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    /// The number of significant bits.
    fn bits(&self) -> u32 {
        for limb in (0..4).rev() {
            if self.0[limb] != 0 {
                return 64 * limb as u32 + (64 - self.0[limb].leading_zeros());
            }
        }
        0
    }

    #[cfg(not(feature = "lean"))]
    fn bit(&self, index: u32) -> bool {
        self.0[(index / 64) as usize] >> (index % 64) & 1 == 1
    }

    fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let (words, bits) = ((shift / 64) as usize, shift % 64);
        let mut limbs = [0; 4];
        for index in words..4 {
            limbs[index] = self.0[index - words] << bits;
            if bits > 0 && index > words {
                limbs[index] |= self.0[index - words - 1] >> (64 - bits);
            }
        }
        Self(limbs)
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let (words, bits) = ((shift / 64) as usize, shift % 64);
        let mut limbs = [0; 4];
        for index in 0..4 - words {
            limbs[index] = self.0[index + words] >> bits;
            if bits > 0 && index + words < 3 {
                limbs[index] |= self.0[index + words + 1] << (64 - bits);
            }
        }
        Self(limbs)
    }

    pub(crate) fn checked_mul_u64(self, factor: u64) -> Option<Self> {
        let mut limbs = [0; 4];
        let mut carry = 0u128;
        for (index, limb) in limbs.iter_mut().enumerate() {
            let product = u128::from(self.0[index]) * u128::from(factor) + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        (carry == 0).then_some(Self(limbs))
    }

    #[cfg(not(feature = "lean"))]
    fn div_u64(self, divisor: u64) -> Self {
        let mut limbs = [0; 4];
        let mut remainder = 0u128;
        for index in (0..4).rev() {
            let current = remainder << 64 | u128::from(self.0[index]);
            limbs[index] = (current / u128::from(divisor)) as u64;
            remainder = current % u128::from(divisor);
        }
        Self(limbs)
    }

    /// The same in digits of 32 bits, which takes no division of 128-bit numbers.
    /// The divisor must fit in one, as the length of a period in seconds does.
    #[cfg(feature = "lean")]
    fn div_u64(self, divisor: u64) -> Self {
        debug_assert!(divisor >> 32 == 0);
        let mut limbs = [0; 4];
        let mut remainder = 0;
        for index in (0..4).rev() {
            for shift in [32, 0] {
                let current = remainder << 32 | (self.0[index] >> shift) & 0xffff_ffff;
                limbs[index] |= (current / divisor) << shift;
                remainder = current % divisor;
            }
        }
        Self(limbs)
    }

    /// Shift-and-subtract division. The divisor must be nonzero.
    #[cfg(not(feature = "lean"))]
    fn div(self, divisor: Self) -> Self {
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for index in (0..self.bits()).rev() {
            let carry = remainder.bit(255);
            remainder = remainder.shl(1);
            remainder.0[0] |= u64::from(self.bit(index));
            if carry || remainder >= divisor {
                remainder = remainder.wrapping_sub(divisor);
                quotient.0[(index / 64) as usize] |= 1 << (index % 64);
            }
        }
        quotient
    }

    /// Long division in digits of 32 bits, Knuth's algorithm D. The divisor must be
    /// nonzero. The plain division above takes a step for each of 256 bits.
    #[cfg(feature = "lean")]
    fn div(self, divisor: Self) -> Self {
        // Both grow by as many bits as the divisor's highest digit lacks.
        let size = divisor.bits().div_ceil(32) as usize;
        let shift = 32 * size as u32 - divisor.bits();
        let divisor = divisor.shl(shift).digits();
        let mut rest = [0; 9];
        rest[..8].copy_from_slice(&self.shl(shift).digits());
        rest[8] = (u128::from(self.0[3]) << shift >> 64) as u32;
        let mut quotient = Self::ZERO;
        for place in (0..=8 - size).rev() {
            let rest = &mut rest[place..=place + size];
            // The highest digits give the quotient's digit, or one or two more.
            let high = u64::from(rest[size]) << 32 | u64::from(rest[size - 1]);
            let mut digit = (high / u64::from(divisor[size - 1])).min(u64::from(u32::MAX));
            let mut carry = 0;
            for (rest, part) in rest.iter_mut().zip(&divisor[..size]) {
                let product = digit * u64::from(*part) + carry;
                let (left, borrow) = rest.overflowing_sub(product as u32);
                *rest = left;
                carry = (product >> 32) + u64::from(borrow);
            }
            let (left, mut negative) = rest[size].overflowing_sub(carry as u32);
            rest[size] = left;
            while negative {
                digit -= 1;
                let mut carry = 0;
                for (rest, part) in rest.iter_mut().zip(&divisor[..size]) {
                    let sum = u64::from(*rest) + u64::from(*part) + carry;
                    *rest = sum as u32;
                    carry = sum >> 32;
                }
                let (left, carried) = rest[size].overflowing_add(carry as u32);
                rest[size] = left;
                negative = !carried;
            }
            quotient.0[place / 2] |= digit << (32 * (place % 2));
        }
        quotient
    }

    /// The digits of 32 bits, the lowest first.
    #[cfg(feature = "lean")]
    fn digits(self) -> [u32; 8] {
        core::array::from_fn(|index| (self.0[index / 2] >> (32 * (index % 2))) as u32)
    }

    /// Decodes a compact target. Refuses the negative, zero and overflowing
    /// encodings that Bitcoin Core's `DeriveTarget` refuses.
    pub fn from_compact(compact: u32) -> Option<Self> {
        let size = compact >> 24;
        let mut word = compact & 0x007f_ffff;
        let value = if size <= 3 {
            word >>= 8 * (3 - size);
            Self::from_u64(u64::from(word))
        } else {
            Self::from_u64(u64::from(word)).shl(8 * (size - 3))
        };
        let negative = word != 0 && compact & 0x0080_0000 != 0;
        let overflow =
            word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
        (!negative && !overflow && !value.is_zero()).then_some(value)
    }

    /// Encodes a target in compact form, as Bitcoin Core's `GetCompact`.
    pub fn to_compact(self) -> u32 {
        let mut size = self.bits().div_ceil(8);
        let mut compact = if size <= 3 {
            (self.0[0] << (8 * (3 - size))) as u32
        } else {
            self.shr(8 * (size - 3)).0[0] as u32
        };
        if compact & 0x0080_0000 != 0 {
            compact >>= 8;
            size += 1;
        }
        compact | size << 24
    }

    /// The expected number of hashes for one block at this target,
    /// `2^256 / (target + 1)`, computed as Bitcoin Core's `GetBlockProof`.
    pub fn block_work(target: Self) -> Self {
        match target.checked_add(Self::ONE) {
            Some(divisor) => Self::ONE
                .checked_add(target.not().div(divisor))
                .expect("work below 2^256"),
            None => Self::ONE,
        }
    }

    /// Scales a target by `numerator / denominator` without overflow.
    pub(crate) fn scale(self, numerator: u64, denominator: u64) -> Option<Self> {
        Some(self.checked_mul_u64(numerator)?.div_u64(denominator))
    }
}

#[cfg(test)]
mod tests {
    use super::U256;

    /// Limbs at the edges, where each place carries into the next one or does not,
    /// against the sum of the digits with a carry in 128 bits.
    #[test]
    fn adds_with_every_carry() {
        let edges = [0, 1, u64::MAX - 1, u64::MAX];
        let number = |choice: usize| core::array::from_fn(|at| edges[choice >> (2 * at) & 3]);
        for one in 0..256 {
            for other in 0..256 {
                let (left, right): ([u64; 4], [u64; 4]) = (number(one), number(other));
                let (mut expected, mut carry) = ([0; 4], 0);
                for at in 0..4 {
                    let sum = u128::from(left[at]) + u128::from(right[at]) + carry;
                    (expected[at], carry) = (sum as u64, sum >> 64);
                }
                let expected = (carry == 0).then_some(U256(expected));
                assert_eq!(U256(left).checked_add(U256(right)), expected);
            }
        }
    }

    #[test]
    fn compact_round_trips_the_genesis_targets() {
        for compact in [0x1d00_ffff, 0x207f_ffff, 0x1703_a30c, 0x1b04_04cb] {
            let target = U256::from_compact(compact).expect("valid target");
            assert_eq!(target.to_compact(), compact);
        }
    }

    /// The examples of Bitcoin Core's `arith_uint256_tests.cpp`, and the largest
    /// digits that fit at the top.
    #[test]
    fn compact_reads_as_in_bitcoin_core() {
        for (compact, digits, shift) in [
            (0x0112_3456, 0x12, 0),
            (0x0212_3456, 0x1234, 0),
            (0x0312_3456, 0x12_3456, 0),
            (0x0412_3456, 0x12_3456, 8),
            (0x0500_9234, 0x9234, 16),
            (0x2012_3456, 0x12_3456, 232),
            (0x207f_ffff, 0x7f_ffff, 232),
            (0x2100_ffff, 0xffff, 240),
            (0x2200_00ff, 0xff, 248),
        ] {
            let expected = U256::from_u64(digits).shl(shift);
            assert_eq!(U256::from_compact(compact), Some(expected), "{compact:x}");
        }
        for zero in [
            0,
            0x0012_3456,
            0x0100_3456,
            0x0200_0056,
            0x0300_0000,
            0x0092_3456,
            0x0180_3456,
            0x0280_0056,
            0x0380_0000,
        ] {
            assert_eq!(U256::from_compact(zero), None, "{zero:x}");
        }
        for (negative, positive) in [
            (0x01fe_dcba, 0x017e_dcba),
            (0x0380_0001, 0x0300_0001),
            (0x04ff_ffff, 0x047f_ffff),
        ] {
            assert_eq!(U256::from_compact(negative), None);
            assert!(U256::from_compact(positive).is_some());
        }
        // Each has a digit beyond the top, and all but the last one below it too.
        for overflowing in [0x2101_0001, 0x2200_0101, 0x2201_0001, 0x2300_0001] {
            assert_eq!(U256::from_compact(overflowing), None, "{overflowing:x}");
        }
        for (compact, shortest) in [
            (0x0112_3456, 0x0112_0000),
            (0x0212_3456, 0x0212_3400),
            (0x0500_9234, 0x0500_9234),
        ] {
            let target = U256::from_compact(compact).unwrap();
            assert_eq!(target.to_compact(), shortest);
        }
    }

    #[test]
    fn compact_refuses_negative_zero_and_overflowing_encodings() {
        assert_eq!(U256::from_compact(0x0492_3456), None);
        assert_eq!(U256::from_compact(0x1d00_0000), None);
        assert_eq!(U256::from_compact(0x2301_0000), None);
        assert_eq!(U256::from_compact(0xff12_3456), None);
    }

    #[test]
    fn genesis_work_matches_bitcoin_core() {
        let mainnet = U256::from_compact(0x1d00_ffff).unwrap();
        assert_eq!(U256::block_work(mainnet), U256::from_u64(0x1_0001_0001));
        let regtest = U256::from_compact(0x207f_ffff).unwrap();
        assert_eq!(U256::block_work(regtest), U256::from_u64(2));
    }

    /// Numbers of every size, many of them with digits of ones or zeros, where a
    /// division in digits guesses wrong most often.
    #[test]
    fn a_quotient_leaves_less_than_the_divisor() {
        let mut state = 1u64;
        let mut number = || {
            let mut digits = [0u32; 8];
            for digit in &mut digits {
                state = state.wrapping_mul(6_364_136_223_846_793_005) + 1;
                *digit = match state >> 61 {
                    0 | 1 => u32::MAX,
                    2 | 3 => 0,
                    4 => 1 << 31,
                    _ => (state >> 24) as u32,
                };
            }
            state = state.wrapping_mul(6_364_136_223_846_793_005) + 1;
            let limb = |at: usize| u64::from(digits[2 * at + 1]) << 32 | u64::from(digits[2 * at]);
            U256([limb(0), limb(1), limb(2), limb(3)]).shr((state >> 56) as u32)
        };
        for _ in 0..200_000 {
            let (dividend, divisor) = (number(), number());
            if divisor.is_zero() {
                continue;
            }
            let quotient = dividend.div(divisor);
            // The product of both, digit by digit, and what it leaves.
            let mut product = U256::ZERO;
            for at in (0..4).rev() {
                product = product.shl(64);
                let part = divisor.checked_mul_u64(quotient.0[at]).expect("no more");
                product = product.checked_add(part).expect("no more");
            }
            let rest = dividend.checked_sub(product).expect("no more");
            assert!(rest < divisor, "{dividend:?} by {divisor:?}");
        }
    }

    #[test]
    fn work_is_what_rust_bitcoin_says() {
        // Every size of a target, with the least, the greatest and other words.
        let mut word = 0x8000u32;
        for size in 3..=32 {
            for _ in 0..100 {
                word = (word * 69 + 1) % 0x80_0000;
                for word in [0x8000, 0x7f_ffff, word.max(0x8000)] {
                    let compact = size << 24 | word;
                    let target = U256::from_compact(compact).unwrap();
                    let bits = bitcoin::CompactTarget::from_consensus(compact);
                    let work = bitcoin::Target::from_compact(bits).to_work();
                    let expected = U256::from_be_bytes(work.to_be_bytes());
                    assert_eq!(U256::block_work(target), expected, "{compact:08x}");
                }
            }
        }
    }
}
