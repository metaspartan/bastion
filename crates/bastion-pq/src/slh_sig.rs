use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};

pub const SLH_N: usize = 64;
pub const SLH_W: usize = 128;
pub const SLH_LOGW: usize = 7;
pub const SLH_LEN1: usize = 74;
pub const SLH_LEN2: usize = 2;
pub const SLH_LEN: usize = SLH_LEN1 + SLH_LEN2;
pub const SLH_H: usize = 72;
pub const SLH_D: usize = 12;
pub const SLH_HP: usize = SLH_H / SLH_D;
pub const SLH_FORS_K: usize = 40;
pub const SLH_FORS_A: usize = 14;
pub const SLH_FORS_T: usize = 1 << SLH_FORS_A;

pub const SLH_PK_BYTES: usize = 2 * SLH_N;
pub const SLH_SIG_BYTES: usize =
    SLH_N + SLH_FORS_K * (1 + SLH_FORS_A) * SLH_N + SLH_D * (SLH_LEN + SLH_HP) * SLH_N;

const ADRS_WOTS_HASH: u32 = 0;
const ADRS_WOTS_PK: u32 = 1;
const ADRS_TREE: u32 = 2;
const ADRS_FORS_TREE: u32 = 3;
const ADRS_FORS_ROOTS: u32 = 4;
const ADRS_WOTS_PRF: u32 = 5;
const ADRS_FORS_PRF: u32 = 6;

#[derive(Clone, Copy)]
struct Adrs {
    bytes: [u8; 32],
}

impl Adrs {
    fn new() -> Self {
        Self { bytes: [0u8; 32] }
    }

    fn set_layer(&mut self, layer: u32) {
        self.bytes[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    fn set_tree(&mut self, tree: u128) {
        self.bytes[4..16].copy_from_slice(&tree.to_be_bytes()[4..16]);
    }

    fn set_type(&mut self, kind: u32) {
        self.bytes[16..20].copy_from_slice(&kind.to_be_bytes());
        self.bytes[20..32].fill(0);
    }

    fn set_keypair(&mut self, kp: u32) {
        self.bytes[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    fn set_chain_or_height(&mut self, val: u32) {
        self.bytes[24..28].copy_from_slice(&val.to_be_bytes());
    }

    fn set_hash_or_index(&mut self, val: u32) {
        self.bytes[28..32].copy_from_slice(&val.to_be_bytes());
    }
}

fn tweak_hash(pk_seed: &[u8; SLH_N], adrs: &Adrs, msg: &[u8]) -> [u8; SLH_N] {
    bastion_tweak_512(b"BASTION-SLH-T-v5", pk_seed, &adrs.bytes, msg, &[])
}

fn tweak_hash_pair(
    pk_seed: &[u8; SLH_N],
    adrs: &Adrs,
    left: &[u8; SLH_N],
    right: &[u8; SLH_N],
) -> [u8; SLH_N] {
    bastion_tweak_512(b"BASTION-SLH-H-v5", pk_seed, &adrs.bytes, left, right)
}

fn prf_node(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], adrs: &Adrs) -> [u8; SLH_N] {
    bastion_tweak_512(b"BASTION-SLH-PRF-v5", pk_seed, &adrs.bytes, sk_seed, &[])
}

fn wots_chain(
    x: [u8; SLH_N],
    start: usize,
    steps: usize,
    pk_seed: &[u8; SLH_N],
    adrs: &mut Adrs,
) -> [u8; SLH_N] {
    let mut tmp = x;
    for i in start..(start + steps) {
        adrs.set_hash_or_index(i as u32);
        tmp = tweak_hash(pk_seed, adrs, &tmp);
    }
    tmp
}

fn base_w128_with_checksum(msg: &[u8; SLH_N]) -> [usize; SLH_LEN] {
    let mut digits = [0usize; SLH_LEN];
    let mut csum: usize = 0;
    let mut bit_pos = 0usize;
    for i in 0..SLH_LEN1 {
        let mut val = 0usize;
        for b in 0..SLH_LOGW {
            if bit_pos < 512 {
                let bit = ((msg[bit_pos / 8] >> (bit_pos % 8)) & 1) as usize;
                val |= bit << b;
                bit_pos += 1;
            }
        }
        digits[i] = val;
        csum += SLH_W - 1 - val;
    }
    digits[SLH_LEN1] = (csum >> 7) & 0x7F;
    digits[SLH_LEN1 + 1] = csum & 0x7F;
    digits
}

fn wots_pk_gen(sk_seed: &[u8; SLH_N], pk_seed: &[u8; SLH_N], base_adrs: &Adrs) -> [u8; SLH_N] {
    let mut prf_adrs = *base_adrs;
    prf_adrs.set_type(ADRS_WOTS_PRF);
    prf_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);

    let mut chain_adrs = *base_adrs;
    chain_adrs.set_type(ADRS_WOTS_HASH);
    chain_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);

    let mut tmp = Vec::with_capacity(SLH_LEN * SLH_N);
    for i in 0..SLH_LEN {
        prf_adrs.set_chain_or_height(i as u32);
        prf_adrs.set_hash_or_index(0);
        let sk_i = prf_node(pk_seed, sk_seed, &prf_adrs);
        chain_adrs.set_chain_or_height(i as u32);
        let pk_i = wots_chain(sk_i, 0, SLH_W - 1, pk_seed, &mut chain_adrs);
        tmp.extend_from_slice(&pk_i);
    }

    let mut pk_adrs = *base_adrs;
    pk_adrs.set_type(ADRS_WOTS_PK);
    pk_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);
    tweak_hash(pk_seed, &pk_adrs, &tmp)
}

fn wots_sign(
    msg: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    base_adrs: &Adrs,
) -> Vec<u8> {
    let digits = base_w128_with_checksum(msg);
    let mut prf_adrs = *base_adrs;
    prf_adrs.set_type(ADRS_WOTS_PRF);
    prf_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);

    let mut chain_adrs = *base_adrs;
    chain_adrs.set_type(ADRS_WOTS_HASH);
    chain_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);

    let mut sig = Vec::with_capacity(SLH_LEN * SLH_N);
    for i in 0..SLH_LEN {
        prf_adrs.set_chain_or_height(i as u32);
        prf_adrs.set_hash_or_index(0);
        let sk_i = prf_node(pk_seed, sk_seed, &prf_adrs);
        chain_adrs.set_chain_or_height(i as u32);
        let node = wots_chain(sk_i, 0, digits[i], pk_seed, &mut chain_adrs);
        sig.extend_from_slice(&node);
    }
    sig
}

fn wots_pk_from_sig(
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    base_adrs: &Adrs,
) -> [u8; SLH_N] {
    let digits = base_w128_with_checksum(msg);
    let mut chain_adrs = *base_adrs;
    chain_adrs.set_type(ADRS_WOTS_HASH);
    chain_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);

    let mut tmp = Vec::with_capacity(SLH_LEN * SLH_N);
    for i in 0..SLH_LEN {
        let mut node = [0u8; SLH_N];
        node.copy_from_slice(&sig[i * SLH_N..(i + 1) * SLH_N]);
        chain_adrs.set_chain_or_height(i as u32);
        let pk_i = wots_chain(node, digits[i], SLH_W - 1 - digits[i], pk_seed, &mut chain_adrs);
        tmp.extend_from_slice(&pk_i);
    }

    let mut pk_adrs = *base_adrs;
    pk_adrs.set_type(ADRS_WOTS_PK);
    pk_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);
    tweak_hash(pk_seed, &pk_adrs, &tmp)
}

fn xmss_subtree(
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    layer: u32,
    tree: u128,
) -> Vec<[u8; SLH_N]> {
    let leaves = 1usize << SLH_HP;
    let mut nodes = vec![[0u8; SLH_N]; 2 * leaves];
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(leaves);
    let chunk_size = (leaves + threads - 1) / threads;
    std::thread::scope(|s| {
        for (chunk_idx, slice) in nodes[leaves..2 * leaves].chunks_mut(chunk_size).enumerate() {
            let start = chunk_idx * chunk_size;
            s.spawn(move || {
                for (offset, slot) in slice.iter_mut().enumerate() {
                    let i = start + offset;
                    let mut adrs = Adrs::new();
                    adrs.set_layer(layer);
                    adrs.set_tree(tree);
                    adrs.set_type(ADRS_WOTS_HASH);
                    adrs.set_keypair(i as u32);
                    *slot = wots_pk_gen(sk_seed, pk_seed, &adrs);
                }
            });
        }
    });
    let mut adrs = Adrs::new();
    adrs.set_layer(layer);
    adrs.set_tree(tree);
    adrs.set_type(ADRS_TREE);
    for h in 1..=SLH_HP {
        let level_size = 1usize << (SLH_HP - h);
        adrs.set_chain_or_height(h as u32);
        for j in 0..level_size {
            adrs.set_hash_or_index(j as u32);
            let idx = level_size + j;
            nodes[idx] = tweak_hash_pair(pk_seed, &adrs, &nodes[2 * idx], &nodes[2 * idx + 1]);
        }
    }
    nodes
}

fn xmss_sign(
    msg: &[u8; SLH_N],
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    layer: u32,
    tree: u128,
    leaf_idx: usize,
) -> (Vec<u8>, [u8; SLH_N]) {
    let nodes = xmss_subtree(sk_seed, pk_seed, layer, tree);
    let mut wots_adrs = Adrs::new();
    wots_adrs.set_layer(layer);
    wots_adrs.set_tree(tree);
    wots_adrs.set_type(ADRS_WOTS_HASH);
    wots_adrs.set_keypair(leaf_idx as u32);
    let mut sig = wots_sign(msg, sk_seed, pk_seed, &wots_adrs);

    let leaves = 1usize << SLH_HP;
    let mut idx = leaves + leaf_idx;
    for _ in 0..SLH_HP {
        let sib = idx ^ 1;
        sig.extend_from_slice(&nodes[sib]);
        idx >>= 1;
    }
    (sig, nodes[1])
}

fn xmss_pk_from_sig(
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    layer: u32,
    tree: u128,
    leaf_idx: usize,
) -> [u8; SLH_N] {
    let wots_len = SLH_LEN * SLH_N;
    let mut wots_adrs = Adrs::new();
    wots_adrs.set_layer(layer);
    wots_adrs.set_tree(tree);
    wots_adrs.set_type(ADRS_WOTS_HASH);
    wots_adrs.set_keypair(leaf_idx as u32);
    let mut node = wots_pk_from_sig(&sig[..wots_len], msg, pk_seed, &wots_adrs);

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(layer);
    tree_adrs.set_tree(tree);
    tree_adrs.set_type(ADRS_TREE);

    let mut idx = leaf_idx;
    for h in 0..SLH_HP {
        let mut sib = [0u8; SLH_N];
        let start = wots_len + h * SLH_N;
        sib.copy_from_slice(&sig[start..start + SLH_N]);
        tree_adrs.set_chain_or_height((h + 1) as u32);
        tree_adrs.set_hash_or_index((idx >> 1) as u32);
        if idx & 1 == 0 {
            node = tweak_hash_pair(pk_seed, &tree_adrs, &node, &sib);
        } else {
            node = tweak_hash_pair(pk_seed, &tree_adrs, &sib, &node);
        }
        idx >>= 1;
    }
    node
}

fn fors_extract_indices(md: &[u8]) -> [usize; SLH_FORS_K] {
    let mut indices = [0usize; SLH_FORS_K];
    let mut bit_pos = 0usize;
    for i in 0..SLH_FORS_K {
        let mut val = 0usize;
        for b in 0..SLH_FORS_A {
            let byte_idx = bit_pos / 8;
            let bit_idx = bit_pos % 8;
            let bit = ((md[byte_idx] >> bit_idx) & 1) as usize;
            val |= bit << b;
            bit_pos += 1;
        }
        indices[i] = val;
    }
    indices
}

fn fors_sign(
    md: &[u8],
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    tree: u128,
    leaf_kp: u32,
) -> (Vec<u8>, [u8; SLH_N]) {
    let indices = fors_extract_indices(md);
    let stride = (1 + SLH_FORS_A) * SLH_N;
    let mut sig = vec![0u8; SLH_FORS_K * stride];
    let mut roots = vec![0u8; SLH_FORS_K * SLH_N];

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(SLH_FORS_K);
    let trees_per_thread = (SLH_FORS_K + threads - 1) / threads;

    std::thread::scope(|s| {
        for (chunk_idx, (sig_chunk, root_chunk)) in sig
            .chunks_mut(trees_per_thread * stride)
            .zip(roots.chunks_mut(trees_per_thread * SLH_N))
            .enumerate()
        {
            let start_i = chunk_idx * trees_per_thread;
            let count = root_chunk.len() / SLH_N;
            s.spawn(move || {
                let mut nodes = vec![[0u8; SLH_N]; 2 * SLH_FORS_T];
                for local in 0..count {
                    let i = start_i + local;
                    let base_leaf = i * SLH_FORS_T;
                    let mut prf_adrs = Adrs::new();
                    prf_adrs.set_layer(0);
                    prf_adrs.set_tree(tree);
                    prf_adrs.set_type(ADRS_FORS_PRF);
                    prf_adrs.set_keypair(leaf_kp);

                    let mut tree_adrs = Adrs::new();
                    tree_adrs.set_layer(0);
                    tree_adrs.set_tree(tree);
                    tree_adrs.set_type(ADRS_FORS_TREE);
                    tree_adrs.set_keypair(leaf_kp);

                    let target = indices[i];
                    let mut sk_val = [0u8; SLH_N];
                    for j in 0..SLH_FORS_T {
                        let global_idx = (base_leaf + j) as u32;
                        prf_adrs.set_hash_or_index(global_idx);
                        let leaf_sk = prf_node(pk_seed, sk_seed, &prf_adrs);
                        if j == target {
                            sk_val = leaf_sk;
                        }
                        tree_adrs.set_chain_or_height(0);
                        tree_adrs.set_hash_or_index(global_idx);
                        nodes[SLH_FORS_T + j] = tweak_hash(pk_seed, &tree_adrs, &leaf_sk);
                    }

                    for h in 1..=SLH_FORS_A {
                        let level_size = 1usize << (SLH_FORS_A - h);
                        let level_base = i * level_size;
                        tree_adrs.set_chain_or_height(h as u32);
                        for j in 0..level_size {
                            tree_adrs.set_hash_or_index((level_base + j) as u32);
                            let idx = level_size + j;
                            nodes[idx] = tweak_hash_pair(
                                pk_seed,
                                &tree_adrs,
                                &nodes[2 * idx],
                                &nodes[2 * idx + 1],
                            );
                        }
                    }

                    let s_off = local * stride;
                    sig_chunk[s_off..s_off + SLH_N].copy_from_slice(&sk_val);
                    let mut idx = SLH_FORS_T + target;
                    for step in 0..SLH_FORS_A {
                        sig_chunk[s_off + (1 + step) * SLH_N..s_off + (2 + step) * SLH_N]
                            .copy_from_slice(&nodes[idx ^ 1]);
                        idx >>= 1;
                    }
                    root_chunk[local * SLH_N..(local + 1) * SLH_N].copy_from_slice(&nodes[1]);
                }
            });
        }
    });

    let mut root_adrs = Adrs::new();
    root_adrs.set_layer(0);
    root_adrs.set_tree(tree);
    root_adrs.set_type(ADRS_FORS_ROOTS);
    root_adrs.set_keypair(leaf_kp);
    let fors_pk = tweak_hash(pk_seed, &root_adrs, &roots);
    (sig, fors_pk)
}

fn fors_pk_from_sig(
    sig: &[u8],
    md: &[u8],
    pk_seed: &[u8; SLH_N],
    tree: u128,
    leaf_kp: u32,
) -> [u8; SLH_N] {
    let indices = fors_extract_indices(md);
    let stride = (1 + SLH_FORS_A) * SLH_N;
    let mut roots = Vec::with_capacity(SLH_FORS_K * SLH_N);

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(0);
    tree_adrs.set_tree(tree);
    tree_adrs.set_type(ADRS_FORS_TREE);
    tree_adrs.set_keypair(leaf_kp);

    for i in 0..SLH_FORS_K {
        let block = &sig[i * stride..(i + 1) * stride];
        let target = indices[i];
        let mut idx = i * SLH_FORS_T + target;
        tree_adrs.set_chain_or_height(0);
        tree_adrs.set_hash_or_index(idx as u32);
        let mut node = tweak_hash(pk_seed, &tree_adrs, &block[..SLH_N]);

        let mut local_idx = target;
        for h in 0..SLH_FORS_A {
            let mut sib = [0u8; SLH_N];
            sib.copy_from_slice(&block[(1 + h) * SLH_N..(2 + h) * SLH_N]);
            idx >>= 1;
            tree_adrs.set_chain_or_height((h + 1) as u32);
            tree_adrs.set_hash_or_index(idx as u32);
            if local_idx & 1 == 0 {
                node = tweak_hash_pair(pk_seed, &tree_adrs, &node, &sib);
            } else {
                node = tweak_hash_pair(pk_seed, &tree_adrs, &sib, &node);
            }
            local_idx >>= 1;
        }
        roots.extend_from_slice(&node);
    }

    let mut root_adrs = Adrs::new();
    root_adrs.set_layer(0);
    root_adrs.set_tree(tree);
    root_adrs.set_type(ADRS_FORS_ROOTS);
    root_adrs.set_keypair(leaf_kp);
    tweak_hash(pk_seed, &root_adrs, &roots)
}

#[derive(Clone)]
pub struct SlhPublicKey {
    pub pk_seed: [u8; SLH_N],
    pub pk_root: [u8; SLH_N],
}

impl SlhPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SLH_PK_BYTES);
        out.extend_from_slice(&self.pk_seed);
        out.extend_from_slice(&self.pk_root);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != SLH_PK_BYTES {
            return Err("Invalid BastionSLH-512 public key length");
        }
        let mut pk_seed = [0u8; SLH_N];
        let mut pk_root = [0u8; SLH_N];
        pk_seed.copy_from_slice(&bytes[..SLH_N]);
        pk_root.copy_from_slice(&bytes[SLH_N..]);
        Ok(Self { pk_seed, pk_root })
    }
}

#[derive(Clone)]
pub struct SlhSecretKey {
    pub sk_seed: [u8; SLH_N],
    pub sk_prf: [u8; SLH_N],
    pub pk: SlhPublicKey,
}

impl Drop for SlhSecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.sk_seed);
        zeroize_bytes(&mut self.sk_prf);
    }
}

pub fn keygen_from_seed(seed: [u8; 64]) -> (SlhPublicKey, SlhSecretKey) {
    let sk_seed = bastion_hash_512_chunks(b"BASTION-SLH-SKSEED-v5", &[&seed]);
    let sk_prf = bastion_hash_512_chunks(b"BASTION-SLH-SKPRF-v5", &[&seed]);
    let pk_seed = bastion_hash_512_chunks(b"BASTION-SLH-PKSEED-v5", &[&seed]);

    let top_nodes = xmss_subtree(&sk_seed, &pk_seed, (SLH_D - 1) as u32, 0);
    let pk = SlhPublicKey {
        pk_seed,
        pk_root: top_nodes[1],
    };
    let sk = SlhSecretKey {
        sk_seed,
        sk_prf,
        pk: pk.clone(),
    };
    (pk, sk)
}

fn hash_message(
    r: &[u8; SLH_N],
    pk: &SlhPublicKey,
    msg: &[u8],
) -> ([u8; 72], u128, usize) {
    let mut digest = [0u8; 81];
    bastion_xof_chunks(
        b"BASTION-SLH-HMSG-v5",
        &[r, &pk.pk_seed, &pk.pk_root, msg],
        &mut digest,
    );
    let mut md = [0u8; 72];
    md.copy_from_slice(&digest[..72]);

    let mut idx_bytes = [0u8; 16];
    idx_bytes[7..16].copy_from_slice(&digest[72..81]);
    let full_idx = u128::from_be_bytes(idx_bytes);
    let leaf_mask = (1u128 << SLH_HP) - 1;
    let leaf_idx = (full_idx & leaf_mask) as usize;
    let tree_idx = full_idx >> SLH_HP;
    (md, tree_idx, leaf_idx)
}

pub fn sign_hedged(sk: &SlhSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let r = bastion_hash_512_chunks(b"BASTION-SLH-R-v5", &[&sk.sk_prf, opt_rand, msg]);
    let (md, mut tree_idx, mut leaf_idx) = hash_message(&r, &sk.pk, msg);

    let (fors_sig, mut current_root) =
        fors_sign(&md, &sk.sk_seed, &sk.pk.pk_seed, tree_idx, leaf_idx as u32);

    let mut sig = Vec::with_capacity(SLH_SIG_BYTES);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&fors_sig);

    let leaf_mask = (1u128 << SLH_HP) - 1;
    for layer in 0..SLH_D {
        let (xmss_s, next_root) = xmss_sign(
            &current_root,
            &sk.sk_seed,
            &sk.pk.pk_seed,
            layer as u32,
            tree_idx,
            leaf_idx,
        );
        sig.extend_from_slice(&xmss_s);
        current_root = next_root;
        leaf_idx = (tree_idx & leaf_mask) as usize;
        tree_idx >>= SLH_HP;
    }
    sig
}

pub fn verify(pk: &SlhPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SLH_SIG_BYTES {
        return false;
    }
    let mut r = [0u8; SLH_N];
    r.copy_from_slice(&sig[..SLH_N]);
    let (md, mut tree_idx, mut leaf_idx) = hash_message(&r, pk, msg);

    let fors_len = SLH_FORS_K * (1 + SLH_FORS_A) * SLH_N;
    let fors_sig = &sig[SLH_N..SLH_N + fors_len];
    let mut current_root = fors_pk_from_sig(fors_sig, &md, &pk.pk_seed, tree_idx, leaf_idx as u32);

    let xmss_stride = (SLH_LEN + SLH_HP) * SLH_N;
    let mut offset = SLH_N + fors_len;
    let leaf_mask = (1u128 << SLH_HP) - 1;

    for layer in 0..SLH_D {
        let layer_sig = &sig[offset..offset + xmss_stride];
        current_root = xmss_pk_from_sig(
            layer_sig,
            &current_root,
            &pk.pk_seed,
            layer as u32,
            tree_idx,
            leaf_idx,
        );
        offset += xmss_stride;
        leaf_idx = (tree_idx & leaf_mask) as usize;
        tree_idx >>= SLH_HP;
    }

    ct_eq(&current_root, &pk.pk_root)
}
