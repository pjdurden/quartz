//! Spike: a 2-input / 2-output shielded payment as a zero-knowledge, hash-based STARK.
//!
//! This is a measurement prototype, not a specification. It exists to answer:
//! how big is the proof, how long does proving and verification take, and does
//! Plonky3's hiding FRI work for a circuit of this shape.
//!
//! See `README.md` for the statement being proven and what is deliberately left out.

pub mod air;
pub mod config;
pub mod layout;
pub mod poseidon;
pub mod witness;

pub use p3_koala_bear::KoalaBear as F;
