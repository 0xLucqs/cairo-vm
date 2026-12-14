//! Precompute the Starknet Pedersen byte windows once for all VM instances.
use starknet_curve::curve_params::{
    PEDERSEN_P0, PEDERSEN_P1, PEDERSEN_P2, PEDERSEN_P3, SHIFT_POINT,
};
use starknet_types_core::curve::{AffinePoint, ProjectivePoint};
use std::io::{BufWriter, Write};

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    let dir = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let mut table = BufWriter::new(std::fs::File::create(dir.join("pedersen.bin"))?);
    // Store Montgomery limbs explicitly so cross-compiling never depends on host
    // endianness or the in-memory layout of the curve types.
    let mut write_point = |point: AffinePoint| -> std::io::Result<()> {
        for coordinate in [point.x(), point.y()] {
            for limb in coordinate.to_raw() {
                table.write_all(&limb.to_le_bytes())?;
            }
        }
        Ok(())
    };
    write_point(SHIFT_POINT)?;
    // For each input the low 248 bits and the top four bits use different bases.
    for (low, high) in [(PEDERSEN_P0, PEDERSEN_P1), (PEDERSEN_P2, PEDERSEN_P3)] {
        let mut base = ProjectivePoint::from_affine_unchecked(low.x(), low.y());
        for _ in 0..31 {
            let mut multiple = base.clone();
            for _ in 1..=u8::MAX {
                write_point(multiple.to_affine().expect("nonzero Pedersen multiple"))?;
                multiple += &base;
            }
            // After emitting 1..=255, the next multiple is the next byte's base.
            base = multiple;
        }
        let mut multiple = ProjectivePoint::identity();
        for _ in 1..=15 {
            multiple += &high;
            write_point(multiple.to_affine().expect("nonzero Pedersen multiple"))?;
        }
    }
    table.flush()
}
