//! Zero-knowledge STARK configuration: hiding FRI over KoalaBear with Keccak Merkle trees.

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};

use crate::F;

pub type Val = F;
/// Degree of the challenge field over KoalaBear. Degree 4 (124 bits) caps
/// security near 100 bits; degree 5 (155 bits) does not.
pub const EXT: usize = 5;
pub const CHALLENGE_BITS: usize = 155;
pub type Challenge = QuinticTrinomialExtensionField<Val>;

/// Smallest trace height whose hiding mask covers `num_queries` FRI queries
/// and the two opening points (zeta and its successor).
pub fn min_rows(num_queries: usize) -> usize {
    (2 * (num_queries + 2 * EXT)).next_power_of_two()
}
pub type ByteHash = Keccak256Hash;
pub type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
pub type FieldHash = SerializingHasher<U64Hash>;
pub type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
pub type ValMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    MyCompress,
    StdRng,
    2,
    4,
    4,
>;
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
pub type Dft = Radix2DitParallel<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
pub type Fri = FriParameters<ChallengeMmcs>;

#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub max_log_arity: usize,
}

fn os_rng() -> StdRng {
    StdRng::try_from_rng(&mut SysRng).expect("OS entropy")
}

pub fn mmcs() -> (ValMmcs, ChallengeMmcs) {
    let u64_hash = U64Hash::new(KeccakF {});
    let field_hash = FieldHash::new(u64_hash);
    let compress = MyCompress::new(u64_hash);
    let val_mmcs = ValMmcs::new(field_hash, compress, 0, os_rng());
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    (val_mmcs, challenge_mmcs)
}

pub fn fri_params(params: Params) -> Fri {
    let (_, challenge_mmcs) = mmcs();
    FriParameters {
        log_blowup: params.log_blowup,
        log_final_poly_len: 0,
        max_log_arity: params.max_log_arity,
        num_queries: params.num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: params.query_pow_bits,
        mmcs: challenge_mmcs,
    }
}

pub fn config(params: Params) -> Config {
    let (val_mmcs, _) = mmcs();
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params(params), EXT, os_rng());
    let challenger = Challenger::from_hasher(vec![], ByteHash {});
    StarkConfig::new(pcs, challenger)
}
