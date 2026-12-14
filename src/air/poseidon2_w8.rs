//! Poseidon2 W8 AIR parameters matching the native Goldilocks permutation.

use p3_goldilocks::poseidon1::GOLDILOCKS_S_BOX_DEGREE;
use p3_goldilocks::{
    GenericPoseidon2LinearLayersGoldilocks, GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS,
    GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8,
};
use p3_poseidon2::ExternalLayerConstants;
use p3_poseidon2_air::{Poseidon2Air, RoundConstants};
use rand::rngs::Xoshiro256PlusPlus;
use rand::{RngExt, SeedableRng};

use crate::config::F;

pub const WIDTH: usize = 8;
const SBOX_DEGREE: u64 = GOLDILOCKS_S_BOX_DEGREE;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8;

/// Poseidon2 W8 AIR over Goldilocks.
pub type Poseidon2W8Air = Poseidon2Air<
    F,
    GenericPoseidon2LinearLayersGoldilocks,
    WIDTH,
    SBOX_DEGREE,
    SBOX_REGISTERS,
    HALF_FULL_ROUNDS,
    PARTIAL_ROUNDS,
>;

/// Generate round constants in native Poseidon2 W8 initialization order.
pub fn build_round_constants() -> RoundConstants<F, WIDTH, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> {
    let mut rng = Xoshiro256PlusPlus::seed_from_u64(1);

    let external = ExternalLayerConstants::<F, WIDTH>::new_from_rng(HALF_FULL_ROUNDS * 2, &mut rng);

    let mut internal: Vec<F> = Vec::with_capacity(PARTIAL_ROUNDS);
    for _ in 0..PARTIAL_ROUNDS {
        internal.push(rng.random());
    }

    RoundConstants::try_from_layers(&external, &internal)
        .expect("SAQAS Poseidon2 W8 round-constant dimensions must match")
}

/// Construct the deterministic Poseidon2 W8 AIR.
pub fn build_poseidon2_air() -> Poseidon2W8Air {
    Poseidon2Air::new(build_round_constants())
}
