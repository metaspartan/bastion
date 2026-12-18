use crate::ct::{ct_eq, ct_eq_mask_usize, ct_select, thread_chunk_pow2, zeroize_bytes};
use crate::hash::{bastion_hash_512_chunks, bastion_tweak_512, bastion_xof_chunks};

pub const SLH_N: usize = 64;
pub const SLH_W: usize = 512;
pub const SLH_LOGW: usize = 9;
pub const SLH_LEN1: usize = 57;
pub const SLH_LEN: usize = SLH_LEN1;
pub const SLH_WOTS_TARGET_SUM: usize = 14_436;
pub const SLH_H: usize = 72;
pub const SLH_D: usize = 8;
pub const SLH_HP: usize = SLH_H / SLH_D;
pub const SLH_FORS_K_TOTAL: usize = 32;
pub const SLH_FORS_TREES: usize = 31;
pub const SLH_FORS_A: usize = 17;
pub const SLH_FORS_T: usize = 1 << SLH_FORS_A;
pub const SLH_FORS_POW_MASK: u32 = (1u32 << SLH_FORS_A) - 1;
const SLH_FORS_MD_BYTES: usize = (SLH_FORS_TREES * SLH_FORS_A + 7) / 8;

pub const SLH_PK_BYTES: usize = 2 * SLH_N;
pub const SLH_XMSS_LAYER_BYTES: usize = 4 + (SLH_LEN + SLH_HP) * SLH_N;
pub const SLH_SIG_BYTES: usize =
    SLH_N + 8 + SLH_FORS_TREES * (1 + SLH_FORS_A) * SLH_N + SLH_D * SLH_XMSS_LAYER_BYTES;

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
    bastion_tweak_512(b"BASTION-SLH-T-v12", pk_seed, &adrs.bytes, msg, &[])
}

fn tweak_hash_pair(
    pk_seed: &[u8; SLH_N],
    adrs: &Adrs,
    left: &[u8; SLH_N],
    right: &[u8; SLH_N],
) -> [u8; SLH_N] {
    bastion_tweak_512(b"BASTION-SLH-H-v12", pk_seed, &adrs.bytes, left, right)
}

fn prf_node(pk_seed: &[u8; SLH_N], sk_seed: &[u8; SLH_N], adrs: &Adrs) -> [u8; SLH_N] {
    bastion_tweak_512(b"BASTION-SLH-PRF-v12", pk_seed, &adrs.bytes, sk_seed, &[])
}

fn wots_chain(
    x: &[u8; SLH_N],
    start: usize,
    steps: usize,
    pk_seed: &[u8; SLH_N],
    adrs: &mut Adrs,
) -> [u8; SLH_N] {
    let mut tmp = *x;
    for i in start..(start + steps) {
        adrs.set_hash_or_index(i as u32);
        tmp = tweak_hash(pk_seed, adrs, &tmp);
    }
    tmp
}

pub fn base_w512_digits(msg: &[u8; SLH_N]) -> [usize; SLH_LEN] {
    let mut digits = [0usize; SLH_LEN];
    let mut bit_pos = 0usize;
    for i in 0..56 {
        let mut val = 0usize;
        for b in 0..9 {
            let byte_idx = bit_pos >> 3;
            let bit_idx = bit_pos & 7;
            val |= (((msg[byte_idx] >> bit_idx) & 1) as usize) << b;
            bit_pos += 1;
        }
        digits[i] = val;
    }
    digits[56] = msg[63] as usize;
    digits
}

pub fn base_w256_digits(msg: &[u8; SLH_N]) -> [usize; SLH_LEN] {
    base_w512_digits(msg)
}

pub fn base_w128_digits(msg: &[u8; SLH_N]) -> [usize; SLH_LEN] {
    base_w512_digits(msg)
}

pub fn wots_c_digit_sum(digits: &[usize; SLH_LEN]) -> usize {
    let mut sum = 0usize;
    for &d in digits {
        sum += d;
    }
    sum
}

fn wots_c_digest(
    pk_seed: &[u8; SLH_N],
    adrs: &Adrs,
    msg: &[u8; SLH_N],
    ctr: u32,
) -> [u8; SLH_N] {
    let ctr_bytes = ctr.to_le_bytes();
    bastion_hash_512_chunks(
        b"BASTION-SLH-WOTSC-v12",
        &[pk_seed, &adrs.bytes, msg, &ctr_bytes],
    )
}

fn wots_c_grind(
    pk_seed: &[u8; SLH_N],
    adrs: &Adrs,
    msg: &[u8; SLH_N],
) -> (u32, [usize; SLH_LEN]) {
    let mut ctr = 0u32;
    loop {
        let digest = wots_c_digest(pk_seed, adrs, msg, ctr);
        let digits = base_w128_digits(&digest);
        if wots_c_digit_sum(&digits) == SLH_WOTS_TARGET_SUM {
            return (ctr, digits);
        }
        ctr = match ctr.checked_add(1) {
            Some(v) => v,
            None => panic!("BastionSLH-512 WOTS+C grinding counter exhausted"),
        };
    }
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
        let mut sk_i = prf_node(pk_seed, sk_seed, &prf_adrs);
        chain_adrs.set_chain_or_height(i as u32);
        let pk_i = wots_chain(&sk_i, 0, SLH_W - 1, pk_seed, &mut chain_adrs);
        zeroize_bytes(&mut sk_i);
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
) -> (u32, Vec<u8>) {
    let (ctr, digits) = wots_c_grind(pk_seed, base_adrs, msg);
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
        let mut sk_i = prf_node(pk_seed, sk_seed, &prf_adrs);
        chain_adrs.set_chain_or_height(i as u32);
        let node = wots_chain(&sk_i, 0, digits[i], pk_seed, &mut chain_adrs);
        zeroize_bytes(&mut sk_i);
        sig.extend_from_slice(&node);
    }
    (ctr, sig)
}

fn wots_pk_from_sig(
    ctr: u32,
    sig: &[u8],
    msg: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    base_adrs: &Adrs,
) -> Option<[u8; SLH_N]> {
    let digest = wots_c_digest(pk_seed, base_adrs, msg, ctr);
    let digits = base_w128_digits(&digest);
    if wots_c_digit_sum(&digits) != SLH_WOTS_TARGET_SUM {
        return None;
    }

    let mut chain_adrs = *base_adrs;
    chain_adrs.set_type(ADRS_WOTS_HASH);
    chain_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);

    let mut tmp = Vec::with_capacity(SLH_LEN * SLH_N);
    for i in 0..SLH_LEN {
        let mut node = [0u8; SLH_N];
        node.copy_from_slice(&sig[i * SLH_N..(i + 1) * SLH_N]);
        chain_adrs.set_chain_or_height(i as u32);
        let pk_i = wots_chain(&node, digits[i], SLH_W - 1 - digits[i], pk_seed, &mut chain_adrs);
        tmp.extend_from_slice(&pk_i);
    }

    let mut pk_adrs = *base_adrs;
    pk_adrs.set_type(ADRS_WOTS_PK);
    pk_adrs.bytes[20..24].copy_from_slice(&base_adrs.bytes[20..24]);
    Some(tweak_hash(pk_seed, &pk_adrs, &tmp))
}

fn xmss_subtree(
    sk_seed: &[u8; SLH_N],
    pk_seed: &[u8; SLH_N],
    layer: u32,
    tree: u128,
) -> Vec<[u8; SLH_N]> {
    let leaves = 1usize << SLH_HP;
    let mut nodes = vec![[0u8; SLH_N]; 2 * leaves];
    let (_, chunk_size) = thread_chunk_pow2(leaves, leaves);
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
    let (ctr, wots_s) = wots_sign(msg, sk_seed, pk_seed, &wots_adrs);

    let mut sig = Vec::with_capacity(SLH_XMSS_LAYER_BYTES);
    sig.extend_from_slice(&ctr.to_le_bytes());
    sig.extend_from_slice(&wots_s);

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
) -> Option<[u8; SLH_N]> {
    let ctr = u32::from_le_bytes([sig[0], sig[1], sig[2], sig[3]]);
    let wots_len = SLH_LEN * SLH_N;
    let mut wots_adrs = Adrs::new();
    wots_adrs.set_layer(layer);
    wots_adrs.set_tree(tree);
    wots_adrs.set_type(ADRS_WOTS_HASH);
    wots_adrs.set_keypair(leaf_idx as u32);
    let mut node = wots_pk_from_sig(ctr, &sig[4..4 + wots_len], msg, pk_seed, &wots_adrs)?;

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(layer);
    tree_adrs.set_tree(tree);
    tree_adrs.set_type(ADRS_TREE);

    let mut idx = leaf_idx;
    for h in 0..SLH_HP {
        let mut sib = [0u8; SLH_N];
        let start = 4 + wots_len + h * SLH_N;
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
    Some(node)
}

fn fors_extract_indices(md: &[u8]) -> [usize; SLH_FORS_TREES] {
    let mut indices = [0usize; SLH_FORS_TREES];
    let mut bit_pos = 0usize;
    for i in 0..SLH_FORS_TREES {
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
    let mut sig = vec![0u8; SLH_FORS_TREES * stride];
    let mut roots = vec![0u8; SLH_FORS_TREES * SLH_N];

    let (_, trees_per_thread) = thread_chunk_pow2(SLH_FORS_TREES, SLH_FORS_TREES);

    std::thread::scope(|s| {
        let mut sig_rem = sig.as_mut_slice();
        let mut root_rem = roots.as_mut_slice();
        let mut start_i = 0usize;
        let mut rem_trees = SLH_FORS_TREES;
        while rem_trees > 0 {
            let count = trees_per_thread.min(rem_trees);
            let (sig_chunk, sr) = sig_rem.split_at_mut(count * stride);
            let (root_chunk, rr) = root_rem.split_at_mut(count * SLH_N);
            sig_rem = sr;
            root_rem = rr;
            let st = start_i;
            start_i += count;
            rem_trees -= count;
            s.spawn(move || {
                let mut stack = [[0u8; SLH_N]; SLH_FORS_A + 1];
                let mut auth = [[0u8; SLH_N]; SLH_FORS_A];
                let mut prev_node = [0u8; SLH_N];
                for local in 0..count {
                    let i = st + local;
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
                    let mut sk_prev = [0u8; SLH_N];
                    for j in 0..SLH_FORS_T {
                        let global_idx = (base_leaf + j) as u32;
                        prf_adrs.set_hash_or_index(global_idx);
                        let mut leaf_sk = prf_node(pk_seed, sk_seed, &prf_adrs);
                        sk_prev.copy_from_slice(&sk_val);
                        ct_select(ct_eq_mask_usize(j, target) != 0, &leaf_sk, &sk_prev, &mut sk_val);
                        tree_adrs.set_chain_or_height(0);
                        tree_adrs.set_hash_or_index(global_idx);
                        let mut node = tweak_hash(pk_seed, &tree_adrs, &leaf_sk);
                        zeroize_bytes(&mut leaf_sk);

                        prev_node.copy_from_slice(&auth[0]);
                        ct_select(ct_eq_mask_usize(j, target ^ 1) != 0, &node, &prev_node, &mut auth[0]);

                        let mut h = 0usize;
                        let mut idx_h = j;
                        while (idx_h & 1) == 1 {
                            let left = stack[h];
                            idx_h >>= 1;
                            h += 1;
                            let level_size = 1usize << (SLH_FORS_A - h);
                            tree_adrs.set_chain_or_height(h as u32);
                            tree_adrs.set_hash_or_index((i * level_size + idx_h) as u32);
                            node = tweak_hash_pair(pk_seed, &tree_adrs, &left, &node);
                            if h < SLH_FORS_A {
                                prev_node.copy_from_slice(&auth[h]);
                                ct_select(
                                    ct_eq_mask_usize(idx_h, (target >> h) ^ 1) != 0,
                                    &node,
                                    &prev_node,
                                    &mut auth[h],
                                );
                            }
                        }
                        stack[h] = node;
                    }
                    zeroize_bytes(&mut sk_prev);

                    let s_off = local * stride;
                    sig_chunk[s_off..s_off + SLH_N].copy_from_slice(&sk_val);
                    zeroize_bytes(&mut sk_val);
                    for step in 0..SLH_FORS_A {
                        sig_chunk[s_off + (1 + step) * SLH_N..s_off + (2 + step) * SLH_N]
                            .copy_from_slice(&auth[step]);
                    }
                    root_chunk[local * SLH_N..(local + 1) * SLH_N]
                        .copy_from_slice(&stack[SLH_FORS_A]);
                }
                for n in &mut stack {
                    zeroize_bytes(n);
                }
                for n in &mut auth {
                    zeroize_bytes(n);
                }
                zeroize_bytes(&mut prev_node);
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
    let mut roots = Vec::with_capacity(SLH_FORS_TREES * SLH_N);

    let mut tree_adrs = Adrs::new();
    tree_adrs.set_layer(0);
    tree_adrs.set_tree(tree);
    tree_adrs.set_type(ADRS_FORS_TREE);
    tree_adrs.set_keypair(leaf_kp);

    for i in 0..SLH_FORS_TREES {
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

impl core::fmt::Debug for SlhSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SlhSecretKey([REDACTED])")
    }
}

pub fn validate_secret_key(sk: &SlhSecretKey) -> bool {
    let top_nodes = xmss_subtree(&sk.sk_seed, &sk.pk.pk_seed, (SLH_D - 1) as u32, 0);
    ct_eq(&top_nodes[1], &sk.pk.pk_root)
}

pub fn keygen_from_seed(mut seed: [u8; 64]) -> (SlhPublicKey, SlhSecretKey) {
    let sk_seed = bastion_hash_512_chunks(b"BASTION-SLH-SKSEED-v12", &[&seed]);
    let sk_prf = bastion_hash_512_chunks(b"BASTION-SLH-SKPRF-v12", &[&seed]);
    let pk_seed = bastion_hash_512_chunks(b"BASTION-SLH-PKSEED-v12", &[&seed]);
    zeroize_bytes(&mut seed);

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

fn hash_message_with_ctr(
    r: &[u8; SLH_N],
    pk: &SlhPublicKey,
    msg: &[u8],
    fors_ctr: u64,
) -> ([u8; SLH_FORS_MD_BYTES], u32, u128, usize) {
    let ctr_bytes = fors_ctr.to_le_bytes();
    let mut digest = [0u8; SLH_FORS_MD_BYTES + 13];
    bastion_xof_chunks(
        b"BASTION-SLH-HMSG-v12",
        &[r, &pk.pk_seed, &pk.pk_root, msg, &ctr_bytes],
        &mut digest,
    );
    let mut md = [0u8; SLH_FORS_MD_BYTES];
    md.copy_from_slice(&digest[..SLH_FORS_MD_BYTES]);

    let pow_bits = u32::from_le_bytes([
        digest[SLH_FORS_MD_BYTES],
        digest[SLH_FORS_MD_BYTES + 1],
        digest[SLH_FORS_MD_BYTES + 2],
        digest[SLH_FORS_MD_BYTES + 3],
    ]) & SLH_FORS_POW_MASK;

    let mut idx_bytes = [0u8; 16];
    idx_bytes[7..16].copy_from_slice(&digest[SLH_FORS_MD_BYTES + 4..SLH_FORS_MD_BYTES + 13]);
    let full_idx = u128::from_be_bytes(idx_bytes) & ((1u128 << SLH_H) - 1);
    let leaf_mask = (1u128 << SLH_HP) - 1;
    let leaf_idx = (full_idx & leaf_mask) as usize;
    let tree_idx = full_idx >> SLH_HP;
    (md, pow_bits, tree_idx, leaf_idx)
}

fn grind_fors_c(
    r: &[u8; SLH_N],
    pk: &SlhPublicKey,
    msg: &[u8],
) -> (u64, [u8; SLH_FORS_MD_BYTES], u128, usize) {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    let batch_per_thread = 16384u64;
    let mut base = 0u64;
    loop {
        let mut found: Vec<Option<u64>> = vec![None; threads];
        std::thread::scope(|s| {
            for (tid, slot) in found.iter_mut().enumerate() {
                let start = base + (tid as u64) * batch_per_thread;
                let end = start + batch_per_thread;
                s.spawn(move || {
                    for ctr in start..end {
                        let (_, pow_bits, _, _) = hash_message_with_ctr(r, pk, msg, ctr);
                        if pow_bits == 0 {
                            *slot = Some(ctr);
                            break;
                        }
                    }
                });
            }
        });
        if let Some(best_ctr) = found.into_iter().flatten().min() {
            let (md, _, tree_idx, leaf_idx) = hash_message_with_ctr(r, pk, msg, best_ctr);
            return (best_ctr, md, tree_idx, leaf_idx);
        }
        base = match base.checked_add((threads as u64) * batch_per_thread) {
            Some(v) => v,
            None => panic!("BastionSLH-512 FORS+C grinding counter exhausted"),
        };
    }
}

pub fn sign_hedged(sk: &SlhSecretKey, msg: &[u8], opt_rand: &[u8; 64]) -> Vec<u8> {
    let r = bastion_hash_512_chunks(b"BASTION-SLH-R-v12", &[&sk.sk_prf, opt_rand, msg]);
    let (fors_ctr, md, mut tree_idx, mut leaf_idx) = grind_fors_c(&r, &sk.pk, msg);

    let (fors_sig, mut current_root) =
        fors_sign(&md, &sk.sk_seed, &sk.pk.pk_seed, tree_idx, leaf_idx as u32);

    let mut sig = Vec::with_capacity(SLH_SIG_BYTES);
    sig.extend_from_slice(&r);
    sig.extend_from_slice(&fors_ctr.to_le_bytes());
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
    if crate::ct::ct_barrier_u8(ct_eq(&current_root, &sk.pk.pk_root) as u8) != 1
        || sig.len() != SLH_SIG_BYTES
        || crate::ct::ct_barrier_u8(verify(&sk.pk, msg, &sig) as u8) != 1
    {
        zeroize_bytes(&mut sig);
        panic!("BastionSLH-512 signing fault-injection check failed");
    }
    sig
}

pub fn verify(pk: &SlhPublicKey, msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SLH_SIG_BYTES {
        return false;
    }
    let mut r = [0u8; SLH_N];
    r.copy_from_slice(&sig[..SLH_N]);
    let fors_ctr = u64::from_le_bytes([
        sig[SLH_N],
        sig[SLH_N + 1],
        sig[SLH_N + 2],
        sig[SLH_N + 3],
        sig[SLH_N + 4],
        sig[SLH_N + 5],
        sig[SLH_N + 6],
        sig[SLH_N + 7],
    ]);
    let (md, pow_bits, mut tree_idx, mut leaf_idx) = hash_message_with_ctr(&r, pk, msg, fors_ctr);
    if pow_bits != 0 {
        return false;
    }

    let fors_len = SLH_FORS_TREES * (1 + SLH_FORS_A) * SLH_N;
    let fors_sig = &sig[SLH_N + 8..SLH_N + 8 + fors_len];
    let mut current_root = fors_pk_from_sig(fors_sig, &md, &pk.pk_seed, tree_idx, leaf_idx as u32);

    let mut offset = SLH_N + 8 + fors_len;
    let leaf_mask = (1u128 << SLH_HP) - 1;

    for layer in 0..SLH_D {
        let layer_sig = &sig[offset..offset + SLH_XMSS_LAYER_BYTES];
        match xmss_pk_from_sig(
            layer_sig,
            &current_root,
            &pk.pk_seed,
            layer as u32,
            tree_idx,
            leaf_idx,
        ) {
            Some(root) => current_root = root,
            None => return false,
        }
        offset += SLH_XMSS_LAYER_BYTES;
        leaf_idx = (tree_idx & leaf_mask) as usize;
        tree_idx >>= SLH_HP;
    }

    ct_eq(&current_root, &pk.pk_root)
}
