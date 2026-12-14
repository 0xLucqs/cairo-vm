//! Byte-window Pedersen for canonical Stark field elements.
use crate::Felt252;
use starknet_types_core::curve::{AffinePoint, ProjectivePoint};

const BYTE_VALUES: usize = u8::MAX as usize;
const POINTS_PER_INPUT: usize = 31 * BYTE_VALUES + 15;
const POINT_BYTES: usize = 64;
// Position zero holds the shift point. Each row skips the zero multiple.
static TABLE: &[u8; (1 + 2 * POINTS_PER_INPUT) * POINT_BYTES] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pedersen.bin"));

#[inline]
fn point(index: usize) -> AffinePoint {
    let bytes = &TABLE.as_chunks::<POINT_BYTES>().0[index];
    let coordinate = |raw: &[u8]| {
        Felt252::from_raw(std::array::from_fn(|i| {
            u64::from_le_bytes(raw.as_chunks::<8>().0[i])
        }))
    };
    AffinePoint::new_unchecked(coordinate(&bytes[..32]), coordinate(&bytes[32..]))
}

pub(super) fn hash(x: &Felt252, y: &Felt252) -> Felt252 {
    let shift = point(0);
    let mut sum = ProjectivePoint::from_affine_unchecked(shift.x(), shift.y());
    for (base, input) in [(0, x), (POINTS_PER_INPUT, y)] {
        // The last byte contains just the four bits using the high generator.
        for (i, digit) in input.to_bytes_le().into_iter().enumerate() {
            if digit != 0 {
                sum += &point(base + i * BYTE_VALUES + usize::from(digit));
            }
        }
    }
    // The reference maps the point at infinity to x = 0.
    sum.z().inverse().map_or(Felt252::ZERO, |inv| sum.x() * inv)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use starknet_types_core::hash::{Pedersen, StarkHash};

    fn compare(x: Felt252, y: Felt252) {
        assert_eq!(hash(&x, &y), Pedersen::hash(&x, &y), "x={x:#x}, y={y:#x}");
    }

    #[test]
    fn every_reachable_byte_multiple_matches_reference() {
        for i in 0..32 {
            let mut bytes = [0; 32];
            for digit in 1..=if i == 31 { 8 } else { u8::MAX } {
                bytes[i] = digit;
                let value = Felt252::from_bytes_le(&bytes);
                compare(value, Felt252::ZERO);
                compare(Felt252::ZERO, value);
            }
        }
    }

    #[test]
    fn generator_split_and_field_boundaries_match_reference() {
        let split = Felt252::from(2u32).pow(248u32);
        let cases = [
            Felt252::ZERO,
            Felt252::ONE,
            split - Felt252::ONE,
            split,
            split + Felt252::ONE,
            Felt252::MAX,
        ];
        for x in cases {
            for y in cases {
                compare(x, y);
            }
        }
    }

    proptest! {
        #[test]
        fn dense_inputs_match_reference(x: [u8; 32], y: [u8; 32]) {
            compare(Felt252::from_bytes_le(&x), Felt252::from_bytes_le(&y));
        }
    }
}
