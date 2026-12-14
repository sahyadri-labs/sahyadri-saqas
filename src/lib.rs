//! SAQAS: standalone signatureless STARK authorization.
//!
//! This library is independent of the Sahyadri blockchain node.

pub mod air;
pub mod config;
pub mod signatureless_auth;

pub use signatureless_auth::{
    decode_signatureless_auth_proof, derive_signatureless_address, encode_signatureless_auth_proof,
    prove_signatureless_auth, verify_signatureless_auth, SignaturelessAuthProof,
    SIGNATURELESS_AUTH_PROFILE_ID,
};
