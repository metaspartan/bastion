use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    let salt_len = (salt.len() as u64).to_le_bytes();
    bastion_hash_512_chunks(b"BASTION-KDF-EXTRACT-v3", &[&salt_len, salt, ikm])
}

pub fn hkdf_expand(prk: &[u8; 64], info: &[u8], out: &mut [u8]) {
    let info_len = (info.len() as u64).to_le_bytes();
    let out_len = (out.len() as u64).to_le_bytes();
    bastion_xof_chunks(
        b"BASTION-KDF-EXPAND-v3",
        &[prk, &info_len, info, &out_len],
        out,
    );
}

pub fn derive_subkey(master_key: &[u8; 64], context: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    hkdf_expand(master_key, context, &mut out);
    out
}

pub fn mac_compute(key: &[u8; 64], msg: &[u8]) -> [u8; 64] {
    bastion_hash_512_chunks(b"BASTION-MAC-512-v3", &[key, msg])
}

pub fn mac_verify(key: &[u8; 64], msg: &[u8], tag: &[u8; 64]) -> bool {
    let mut expected = mac_compute(key, msg);
    let ok = ct_eq(&expected, tag);
    zeroize_bytes(&mut expected);
    ok
}

pub const PWKDF_MAX_BLOCKS: usize = 4_194_304;
pub const PWKDF_MAX_PASSES: usize = 1024;

pub fn derive_password_key(
    password: &[u8],
    salt: &[u8; 32],
    mem_blocks: usize,
    passes: usize,
) -> Result<[u8; 64], &'static str> {
    if mem_blocks < 16 || mem_blocks > PWKDF_MAX_BLOCKS || passes < 1 || passes > PWKDF_MAX_PASSES {
        return Err("Invalid memory-hard KDF parameters");
    }
    let params = [
        (mem_blocks as u64).to_le_bytes(),
        (passes as u64).to_le_bytes(),
    ];
    let mut seed = bastion_hash_512_chunks(
        b"BASTION-PWKDF-INIT-v3",
        &[password, salt, &params[0], &params[1]],
    );

    let mut mem: Vec<[u8; 64]> = Vec::new();
    if mem.try_reserve_exact(mem_blocks).is_err() {
        zeroize_bytes(&mut seed);
        return Err("Insufficient memory for password KDF");
    }
    mem.resize(mem_blocks, [0u8; 64]);
    for i in 0..mem_blocks {
        let ib = (i as u64).to_le_bytes();
        mem[i] = bastion_tweak_512(b"BASTION-PWKDF-FILL-v3", &seed, &ib, salt, &[]);
    }

    let mut mixed = [0u8; 64];
    for p in 0..passes {
        let pb = (p as u64).to_le_bytes();
        for i in 0..mem_blocks {
            let ib = (i as u64).to_le_bytes();
            let prev = if i == 0 { mem_blocks - 1 } else { i - 1 };
            let idx_hash = bastion_tweak_512(b"BASTION-PWKDF-IDX-v3", salt, &pb, &ib, &[]);
            let ref_idx = (u64::from_le_bytes(idx_hash[..8].try_into().unwrap()) as usize)
                % mem_blocks;
            for k in 0..64 {
                mixed[k] = mem[prev][k] ^ mem[ref_idx][k] ^ mem[i][k];
            }
            mem[i] = bastion_tweak_512(b"BASTION-PWKDF-MIX-v3", &mixed, &pb, &ib, salt);
        }
    }
    zeroize_bytes(&mut mixed);

    let mut acc = [0u8; 64];
    for block in &mem {
        for k in 0..64 {
            acc[k] ^= block[k];
        }
    }
    let out = bastion_hash_512_chunks(b"BASTION-PWKDF-FINAL-v3", &[&acc, &mem[mem_blocks - 1], salt]);

    zeroize_bytes(&mut seed);
    zeroize_bytes(&mut acc);
    for block in &mut mem {
        zeroize_bytes(block);
    }
    Ok(out)
}
