pub mod aead;
pub mod blake3;
pub mod code_kem;
pub mod ct;
pub mod hash;
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod keccak;
pub mod plain_lwe_kem;
pub mod rng;
pub mod slh_sig;
pub mod zkp_sd_sig;

pub const SUITE_NAME: &str = "BastionPQ-512";
pub const SUITE_VERSION: &str = "2.0.0";
