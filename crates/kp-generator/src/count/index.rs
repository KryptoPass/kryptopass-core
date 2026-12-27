//! The position of an output, as secret as the output itself.

use num_bigint::BigUint;
use rand_core::CryptoRngCore;
use zeroize::Zeroizing;

/// `BigUint` cannot be wiped, so a drawn index lives here and only the counts,
/// which are public, use it.
pub(crate) struct SecretIndex {
    /// Least significant first.
    digits: Zeroizing<Vec<u64>>,
}

/// A draw is rejected with probability below one half, so running out of
/// attempts means that the source of randomness is broken.
const ATTEMPTS: usize = 128;

impl SecretIndex {
    /// A uniform index below `count`. `None` if the source of randomness
    /// fails or if `count` is zero.
    pub(crate) fn draw(count: &BigUint, rng: &mut impl CryptoRngCore) -> Option<Self> {
        if *count == BigUint::ZERO {
            return None;
        }
        let bits = (count - 1_u32).bits();
        let mut index = Self::zero(count);
        if bits == 0 {
            return Some(index);
        }
        let mut bytes = Zeroizing::new(vec![0; index.digits.len() * 8]);
        let used = usize::try_from(bits.div_ceil(8)).ok()?;
        let spare = bits.wrapping_neg() % 8;
        for _ in 0..ATTEMPTS {
            rng.try_fill_bytes(&mut bytes[..used]).ok()?;
            bytes[used - 1] &= u8::MAX >> spare;
            for (digit, bytes) in index.digits.iter_mut().zip(bytes.chunks_exact(8)) {
                *digit = bytes
                    .iter()
                    .rev()
                    .fold(0, |digit, byte| digit << 8 | u64::from(*byte));
            }
            if index.is_below(count) {
                return Some(index);
            }
        }
        None
    }

    fn zero(count: &BigUint) -> Self {
        Self {
            digits: Zeroizing::new(vec![0; count.iter_u64_digits().len()]),
        }
    }

    pub(crate) fn is_below(&self, count: &BigUint) -> bool {
        let count = count.iter_u64_digits();
        let size = self.digits.len().max(count.len());
        let padded = self.digits.iter().copied().chain(std::iter::repeat(0));
        // The last digit that differs is the one that decides.
        padded
            .zip(count.chain(std::iter::repeat(0)))
            .take(size)
            .fold(
                false,
                |below, (digit, other)| {
                    if digit == other { below } else { digit < other }
                },
            )
    }

    /// The caller has checked that `count` is not greater.
    pub(crate) fn subtract(&mut self, count: &BigUint) {
        let mut borrow = false;
        let count = count.iter_u64_digits().chain(std::iter::repeat(0));
        for (digit, other) in self.digits.iter_mut().zip(count) {
            let (partial, under) = digit.overflowing_sub(other);
            let (result, under_again) = partial.overflowing_sub(u64::from(borrow));
            *digit = result;
            borrow = under || under_again;
        }
    }

    /// Divides by `count` and keeps the remainder. The quotient is known to
    /// be below `limit`.
    pub(crate) fn divide(&mut self, count: &BigUint, limit: u32) -> u32 {
        let mut quotient = 0;
        for shift in (0..u32::BITS - limit.leading_zeros()).rev() {
            let part = count << shift;
            if !self.is_below(&part) {
                self.subtract(&part);
                quotient |= 1 << shift;
            }
        }
        quotient
    }
}

#[cfg(test)]
impl SecretIndex {
    pub(crate) fn new(index: &BigUint, count: &BigUint) -> Self {
        let mut result = Self::zero(count);
        for (digit, value) in result.digits.iter_mut().zip(index.iter_u64_digits()) {
            *digit = value;
        }
        result
    }

    fn value(&self) -> BigUint {
        self.digits
            .iter()
            .rev()
            .fold(BigUint::ZERO, |value, digit| (value << 64_u32) + *digit)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test fixtures")]
mod tests {
    use std::num::NonZeroU32;

    use rand_chacha::ChaCha20Rng;
    use rand_core::{CryptoRng, Error, RngCore, SeedableRng};

    use super::*;

    /// Repeats the same byte, or fails.
    struct Broken(Option<u8>);

    impl RngCore for Broken {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, bytes: &mut [u8]) {
            bytes.fill(self.0.unwrap_or_default());
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
            let byte = self.0.ok_or(NonZeroU32::MIN)?;
            bytes.fill(byte);
            Ok(())
        }
    }
    impl CryptoRng for Broken {}

    #[test]
    fn arithmetic_agrees_with_biguint() {
        let count = (BigUint::from(1_u32) << 200_u32) + 12_345_u32;
        let value = (BigUint::from(7_u32) << 190_u32) + 99_u32;
        let part = (BigUint::from(1_u32) << 189_u32) + 3_u32;
        let mut index = SecretIndex::new(&value, &count);
        assert!(index.is_below(&count) && !index.is_below(&value) && !index.is_below(&part));
        assert_eq!(index.divide(&part, 100), 14);
        assert_eq!(index.value(), &value - &part * 14_u32);
        let wide = BigUint::from(1_u32) << 900_u32;
        assert!(index.is_below(&wide));
    }

    #[test]
    fn every_index_is_drawn_equally_often() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        for count in [1_u32, 2, 3, 5, 200, 257] {
            let draws = 2_000 * count;
            let mut seen = vec![0_u32; count as usize];
            for _ in 0..draws {
                let index = SecretIndex::draw(&count.into(), &mut rng).unwrap();
                seen[usize::try_from(index.digits[0]).unwrap()] += 1;
            }
            // Ten standard deviations around the 2000 expected.
            assert!(
                seen.iter().all(|times| (1_550..2_450).contains(times)),
                "{count}: {seen:?}"
            );
        }
    }

    #[test]
    fn a_broken_source_is_an_error_instead_of_an_endless_loop() {
        let count = BigUint::from(200_u32);
        assert!(SecretIndex::draw(&count, &mut Broken(None)).is_none());
        assert!(SecretIndex::draw(&count, &mut Broken(Some(0xFF))).is_none());
        assert!(SecretIndex::draw(&count, &mut Broken(Some(0))).is_some());
        assert!(SecretIndex::draw(&BigUint::ZERO, &mut Broken(Some(0))).is_none());
    }
}
