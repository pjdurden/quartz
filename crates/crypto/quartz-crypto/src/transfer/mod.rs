//! The transfer proof: a zero-knowledge STARK for a 2-input, 2-output
//! movement of one asset, with a public amount entering or leaving the pool.

pub mod air;
pub mod layout;
mod trace;

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::PrimeCharacteristicRing;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::StarkConfig;
use p3rand::rngs::{StdRng, SysRng};
use p3rand::SeedableRng;
use serde::{Deserialize, Serialize};

use crate::field::{Digest, F};
use crate::note::{commitment, nullifier, value_limbs, MAX_POSITION};
use crate::tree::{root_from_path, Path};
use air::TransferAir;
use layout::*;

/// Degree of the challenge field over KoalaBear (155 bits).
pub const EXT: usize = 5;
pub const CHALLENGE_BITS: usize = 155;
pub const LOG_BLOWUP: usize = 4;
pub const NUM_QUERIES: usize = 54;
pub const QUERY_POW_BITS: usize = 16;
pub const MAX_LOG_ARITY: usize = 3;
/// The height a proof must name: log2 of the 128 trace rows, plus one for the
/// random rows the zero-knowledge layer interleaves. The statement is defined
/// for this height only.
pub const DEGREE_BITS: usize = 8;
/// Upper bound on an encoded proof accepted by the verifier.
pub const MAX_PROOF_SIZE: usize = 200 * 1024;

/// Absorbed into the transcript before anything else. Any change to the
/// statement or the parameters must change this string.
const TRANSCRIPT_DOMAIN: &[u8] =
    b"quartz.transfer.v2/koalabear-quintic/poseidon2-24/keccak256/rows=128/degree-bits=8/tree=48/blowup=16/arity=8/queries=54/pow=16";

type Val = F;
type Challenge = QuinticTrinomialExtensionField<Val>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
type ValMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    StdRng,
    2,
    4,
    4,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;
type Proof = p3_uni_stark::Proof<Config>;

fn os_rng() -> StdRng {
    StdRng::try_from_rng(&mut SysRng).expect("operating system randomness is available")
}

/// The verifier never uses its random generators (they only blind the
/// prover's commitments), so it gets fixed ones: verification must not depend
/// on the operating system, or validators could disagree about a proof.
fn fixed_rng() -> StdRng {
    StdRng::seed_from_u64(0)
}

fn mmcs(rng: fn() -> StdRng) -> (ValMmcs, ChallengeMmcs) {
    let u64_hash = U64Hash::new(KeccakF {});
    let val_mmcs = ValMmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0, rng());
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    (val_mmcs, challenge_mmcs)
}

fn fri_params(rng: fn() -> StdRng) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs: mmcs(rng).1,
    }
}

fn config() -> Config {
    config_with(os_rng)
}

fn verifier_config() -> Config {
    config_with(fixed_rng)
}

fn config_with(rng: fn() -> StdRng) -> Config {
    let pcs = Pcs::new(Dft::default(), mmcs(rng).0, fri_params(rng), EXT, rng());
    let challenger = Challenger::from_hasher(TRANSCRIPT_DOMAIN.to_vec(), ByteHash {});
    StarkConfig::new(pcs, challenger)
}

/// The public part of a transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPublic {
    pub anchor: Digest,
    pub nullifiers: [Digest; 2],
    pub commitments: [Digest; 2],
    pub asset: Digest,
    /// Value entering the shielded pool.
    pub pub_in: u64,
    /// Value leaving the shielded pool.
    pub pub_out: u64,
    /// Digest of the transaction this transfer belongs to.
    pub binding: Digest,
}

impl TransferPublic {
    fn values(&self) -> Vec<F> {
        let mut public = vec![F::ZERO; NUM_PUBLIC];
        let mut put = |at: usize, digest: &Digest| public[at..at + 8].copy_from_slice(&digest.0);
        put(PUB_ANCHOR, &self.anchor);
        put(PUB_NF[0], &self.nullifiers[0]);
        put(PUB_NF[1], &self.nullifiers[1]);
        put(PUB_CM[0], &self.commitments[0]);
        put(PUB_CM[1], &self.commitments[1]);
        put(PUB_ASSET, &self.asset);
        put(PUB_BINDING, &self.binding);
        for (i, limb) in value_limbs(self.pub_in).into_iter().enumerate() {
            public[PUB_IN + i] = F::from_u32(limb);
        }
        for (i, limb) in value_limbs(self.pub_out).into_iter().enumerate() {
            public[PUB_OUT + i] = F::from_u32(limb);
        }
        public
    }
}

/// A note being spent.
#[derive(Clone, Debug)]
pub struct InputWitness {
    pub ask: Digest,
    pub nk: Digest,
    pub value: u64,
    pub rseed: Digest,
    pub position: u64,
    pub path: Path,
    /// A dummy input has value 0 and is not checked for membership.
    pub dummy: bool,
}

impl InputWitness {
    /// A zero-value input that spends nothing, with a random nullifier.
    pub fn dummy(rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng)) -> Self {
        Self {
            ask: Digest::random(rng),
            nk: Digest::random(rng),
            value: 0,
            rseed: Digest::random(rng),
            position: 0,
            path: [Digest::ZERO; crate::note::TREE_HEIGHT],
            dummy: true,
        }
    }

    pub fn owner(&self) -> Digest {
        use crate::hash::{hash, tag};
        hash(
            tag::OWNER,
            0,
            hash(tag::AK, 0, self.ask, Digest::ZERO),
            self.nk,
        )
    }

    pub fn commitment(&self, asset: Digest) -> Digest {
        commitment(self.owner(), asset, self.value, self.rseed)
    }

    pub fn nullifier(&self, asset: Digest) -> Digest {
        nullifier(self.nk, self.commitment(asset), self.position)
    }
}

/// A note being created.
#[derive(Clone, Copy, Debug)]
pub struct OutputWitness {
    pub owner: Digest,
    pub value: u64,
    pub rseed: Digest,
}

impl OutputWitness {
    pub fn commitment(&self, asset: Digest) -> Digest {
        commitment(self.owner, asset, self.value, self.rseed)
    }
}

#[derive(Clone, Debug)]
pub struct TransferWitness {
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 2],
}

impl TransferWitness {
    /// The public values this witness proves, for the given anchor, asset,
    /// public amounts and transaction binding.
    pub fn public(
        &self,
        anchor: Digest,
        asset: Digest,
        pub_in: u64,
        pub_out: u64,
        binding: Digest,
    ) -> TransferPublic {
        TransferPublic {
            anchor,
            nullifiers: [
                self.inputs[0].nullifier(asset),
                self.inputs[1].nullifier(asset),
            ],
            commitments: [
                self.outputs[0].commitment(asset),
                self.outputs[1].commitment(asset),
            ],
            asset,
            pub_in,
            pub_out,
            binding,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProveError {
    #[error("input {0}: position is out of range")]
    Position(usize),
    #[error("input {0}: a dummy input must have value 0")]
    DummyValue(usize),
    #[error("input {0}: the note is not in the tree under this anchor")]
    NotInTree(usize),
    #[error("input {0}: nullifier does not match the public value")]
    Nullifier(usize),
    #[error("output {0}: commitment does not match the public value")]
    Commitment(usize),
    #[error("the two nullifiers are equal")]
    DuplicateNullifier,
    #[error("the transfer does not balance")]
    Balance,
    #[error("the prover failed: {0}")]
    Prover(String),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("proof is too large")]
    TooLarge,
    #[error("proof is malformed")]
    Malformed,
    #[error("the two nullifiers are equal")]
    DuplicateNullifier,
    #[error("proof does not verify")]
    Invalid,
}

/// An encoded transfer proof.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProof(pub Vec<u8>);

impl core::fmt::Debug for TransferProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TransferProof({} bytes)", self.0.len())
    }
}

/// Checks the statement directly, so that a wrong witness is reported as an
/// error instead of producing a proof that fails to verify.
fn check(public: &TransferPublic, witness: &TransferWitness) -> Result<(), ProveError> {
    let mut balance = public.pub_in as i128 - public.pub_out as i128;
    for (i, input) in witness.inputs.iter().enumerate() {
        if input.position > MAX_POSITION {
            return Err(ProveError::Position(i));
        }
        let cm = input.commitment(public.asset);
        if input.dummy {
            if input.value != 0 {
                return Err(ProveError::DummyValue(i));
            }
        } else if root_from_path(cm, input.position, &input.path) != public.anchor {
            return Err(ProveError::NotInTree(i));
        }
        if nullifier(input.nk, cm, input.position) != public.nullifiers[i] {
            return Err(ProveError::Nullifier(i));
        }
        balance += input.value as i128;
    }
    for (j, output) in witness.outputs.iter().enumerate() {
        if output.commitment(public.asset) != public.commitments[j] {
            return Err(ProveError::Commitment(j));
        }
        balance -= output.value as i128;
    }
    if public.nullifiers[0] == public.nullifiers[1] {
        return Err(ProveError::DuplicateNullifier);
    }
    if balance != 0 {
        return Err(ProveError::Balance);
    }
    Ok(())
}

/// Proves a transfer.
pub fn prove(
    public: &TransferPublic,
    witness: &TransferWitness,
) -> Result<TransferProof, ProveError> {
    check(public, witness)?;
    prove_unchecked(public, witness)
}

/// Proves without checking the witness first. A false statement yields a proof
/// that does not verify (or a prover error); used by tests.
pub fn prove_unchecked(
    public: &TransferPublic,
    witness: &TransferWitness,
) -> Result<TransferProof, ProveError> {
    let trace = trace::build(public, witness);
    let proof: Proof = p3_uni_stark::prove(&config(), &TransferAir::new(), trace, &public.values())
        .map_err(|e| ProveError::Prover(format!("{e:?}")))?;
    let bytes = postcard::to_allocvec(&proof).map_err(|e| ProveError::Prover(e.to_string()))?;
    Ok(TransferProof(bytes))
}

/// Verifies a transfer proof against its public values.
pub fn verify(public: &TransferPublic, proof: &TransferProof) -> Result<(), VerifyError> {
    if proof.0.len() > MAX_PROOF_SIZE {
        return Err(VerifyError::TooLarge);
    }
    if public.nullifiers[0] == public.nullifiers[1] {
        return Err(VerifyError::DuplicateNullifier);
    }
    let values = public.values();
    // A malformed proof must never take a validator down: treat a panic in
    // decoding or verification as a rejection.
    let outcome = std::panic::catch_unwind(|| {
        let (decoded, rest): (Proof, &[u8]) =
            postcard::take_from_bytes(&proof.0).map_err(|_| VerifyError::Malformed)?;
        if !rest.is_empty() {
            return Err(VerifyError::Malformed);
        }
        // One proof, one byte string: the encoding allows overlong integers
        // and unreduced field elements, which would let anyone alter a
        // pending transaction's bytes (and so its id) or pad it for free.
        if postcard::to_allocvec(&decoded).ok().as_deref() != Some(&proof.0[..]) {
            return Err(VerifyError::Malformed);
        }
        // The trace height is part of the statement: the proof names it, and
        // only the scheduled height is accepted.
        if decoded.degree_bits != DEGREE_BITS {
            return Err(VerifyError::Invalid);
        }
        p3_uni_stark::verify(&verifier_config(), &TransferAir::new(), &decoded, &values)
            .map_err(|_| VerifyError::Invalid)
    });
    outcome.unwrap_or(Err(VerifyError::Invalid))
}

/// Security of the proof system for this statement, in bits, as estimated by
/// the proof library: (proven, conjectured).
pub fn security_bits() -> (usize, usize) {
    use p3_field::coset::TwoAdicMultiplicativeCoset;
    use p3_uni_stark::{
        AirLayout, ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams,
    };
    let air = TransferAir::new();
    let fri = fri_params(fixed_rng);
    // The length a proof actually commits to, zero-knowledge rows included.
    let log_rows = DEGREE_BITS;
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        &air,
        AirLayout::from_air::<Val>(&air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, log_rows).expect("valid domain"),
        CHALLENGE_BITS,
        128,
        2,
        OpeningShape::hiding(EXT),
        fri.grinding_sites(),
    );
    (
        ProvenSecurity::compute_from_proof(log_rows, &params).security_bits(),
        ConjecturedSecurity::compute_from_params(&params, log_rows).security_bits,
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review_tests;
