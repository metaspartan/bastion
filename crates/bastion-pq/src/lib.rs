pub mod aead;
pub mod armor;
pub mod blake3;
pub mod cert;
pub mod code_kem;
pub mod ct;
pub mod dual_code_kem;
pub mod dual_mq_sig;
pub mod easy;
pub mod hash;
#[cfg(feature = "plain-lwe")]
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod kdf;
pub mod keccak;
pub mod mdpc_kem;
pub mod mq_sig;
pub mod mqom_sig;
#[cfg(feature = "plain-lwe")]
pub mod plain_lwe_kem;
#[cfg(feature = "plain-lwe")]
pub mod prime_kem;
pub mod ratchet;
pub mod rng;
pub mod slh_sig;
pub mod threshold;
pub mod threshold_mq;
#[cfg(feature = "plain-lwe")]
pub mod tri_kem;
pub mod zkp_sd_sig;

pub const SUITE_NAME: &str = "BastionPQ-512";
pub const SUITE_VERSION: &str = "18.0.0";
pub const HAS_UNSTRUCTURED_LATTICE_LEG: bool = cfg!(feature = "plain-lwe");
pub const ACTIVE_PROFILE: &str = if cfg!(feature = "plain-lwe") {
    "HybridDefenseInDepth"
} else {
    "ZeroLattice"
};
