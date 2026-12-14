use crate::blake3::{blake3_512_chunks, blake3_xof_chunks_xor};
use crate::ct::zeroize_bytes;
use crate::keccak::{sha3_512_chunks, shake256_chunks};

pub fn bastion_hash_1024_chunks(domain: &[u8], chunks: &[&[u8]]) -> [u8; 128] {
    let dom_len = (domain.len() as u64).to_le_bytes();
    let mut sha_buf = [&[][..]; 12];
    let mut b3_buf = [&[][..]; 12];
    let (mut h1, mut h2) = if chunks.len() <= 9 {
        sha_buf[0] = b"\x00BASTION-DUAL-SHA3\x00";
        sha_buf[1] = &dom_len;
        sha_buf[2] = domain;
        b3_buf[0] = b"\x01BASTION-DUAL-BLAKE3\x00";
        b3_buf[1] = &dom_len;
        b3_buf[2] = domain;
        for i in 0..chunks.len() {
            sha_buf[3 + i] = chunks[i];
            b3_buf[3 + i] = chunks[i];
        }
        let n = 3 + chunks.len();
        (sha3_512_chunks(&sha_buf[..n]), blake3_512_chunks(&b3_buf[..n]))
    } else {
        let mut sha_vec = Vec::with_capacity(chunks.len() + 3);
        sha_vec.push(b"\x00BASTION-DUAL-SHA3\x00".as_slice());
        sha_vec.push(&dom_len);
        sha_vec.push(domain);
        sha_vec.extend_from_slice(chunks);

        let mut b3_vec = Vec::with_capacity(chunks.len() + 3);
        b3_vec.push(b"\x01BASTION-DUAL-BLAKE3\x00".as_slice());
        b3_vec.push(&dom_len);
        b3_vec.push(domain);
        b3_vec.extend_from_slice(chunks);
        (sha3_512_chunks(&sha_vec), blake3_512_chunks(&b3_vec))
    };
    let mut out = [0u8; 128];
    out[..64].copy_from_slice(&h1);
    out[64..].copy_from_slice(&h2);
    zeroize_bytes(&mut h1);
    zeroize_bytes(&mut h2);
    out
}

pub fn bastion_hash_512_chunks(domain: &[u8], chunks: &[&[u8]]) -> [u8; 64] {
    let mut dual = bastion_hash_1024_chunks(domain, chunks);
    let mut s1 = sha3_512_chunks(&[b"BASTION-COMBINE-512-S\x00", domain, &dual]);
    let mut s2 = blake3_512_chunks(&[b"BASTION-COMBINE-512-B\x00", domain, &dual]);
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = s1[i] ^ s2[i];
    }
    zeroize_bytes(&mut dual);
    zeroize_bytes(&mut s1);
    zeroize_bytes(&mut s2);
    out
}

pub fn bastion_tweak_512(domain: &[u8], a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> [u8; 64] {
    let dl = (domain.len() as u64).to_le_bytes();
    let al = (a.len() as u64).to_le_bytes();
    let bl = (b.len() as u64).to_le_bytes();
    let cl = (c.len() as u64).to_le_bytes();
    let d_len = (d.len() as u64).to_le_bytes();
    let mut s1 = sha3_512_chunks(&[
        b"\x04", &dl, domain, &al, a, &bl, b, &cl, c, &d_len, d,
    ]);
    let mut s2 = blake3_512_chunks(&[
        b"\x05", &dl, domain, &al, a, &bl, b, &cl, c, &d_len, d,
    ]);
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = s1[i] ^ s2[i];
    }
    zeroize_bytes(&mut s1);
    zeroize_bytes(&mut s2);
    out
}

pub fn bastion_hash_512(domain: &[u8], data: &[u8]) -> [u8; 64] {
    bastion_hash_512_chunks(domain, &[data])
}

pub fn bastion_hash_1024(domain: &[u8], data: &[u8]) -> [u8; 128] {
    bastion_hash_1024_chunks(domain, &[data])
}

pub fn bastion_xof_chunks(domain: &[u8], chunks: &[&[u8]], out: &mut [u8]) {
    let dom_len = (domain.len() as u64).to_le_bytes();
    if chunks.len() <= 9 {
        let mut sha_buf = [&[][..]; 12];
        let mut b3_buf = [&[][..]; 12];
        sha_buf[0] = b"\x02BASTION-XOF-SHAKE\x00";
        sha_buf[1] = &dom_len;
        sha_buf[2] = domain;
        b3_buf[0] = b"\x03BASTION-XOF-BLAKE3\x00";
        b3_buf[1] = &dom_len;
        b3_buf[2] = domain;
        for i in 0..chunks.len() {
            sha_buf[3 + i] = chunks[i];
            b3_buf[3 + i] = chunks[i];
        }
        let n = 3 + chunks.len();
        shake256_chunks(&sha_buf[..n], out);
        blake3_xof_chunks_xor(&b3_buf[..n], out);
    } else {
        let mut sha_vec = Vec::with_capacity(chunks.len() + 3);
        sha_vec.push(b"\x02BASTION-XOF-SHAKE\x00".as_slice());
        sha_vec.push(&dom_len);
        sha_vec.push(domain);
        sha_vec.extend_from_slice(chunks);

        let mut b3_vec = Vec::with_capacity(chunks.len() + 3);
        b3_vec.push(b"\x03BASTION-XOF-BLAKE3\x00".as_slice());
        b3_vec.push(&dom_len);
        b3_vec.push(domain);
        b3_vec.extend_from_slice(chunks);

        shake256_chunks(&sha_vec, out);
        blake3_xof_chunks_xor(&b3_vec, out);
    }
}

pub fn bastion_xof(domain: &[u8], data: &[u8], out: &mut [u8]) {
    bastion_xof_chunks(domain, &[data], out);
}
