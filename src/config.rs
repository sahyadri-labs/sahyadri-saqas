//! Standalone Goldilocks field configuration.

use p3_dft::Radix2DitParallel;
use p3_goldilocks::Goldilocks;

/// SAQAS base field.
pub type F = Goldilocks;

/// SAQAS two-adic DFT implementation.
pub type Dft = Radix2DitParallel<F>;
