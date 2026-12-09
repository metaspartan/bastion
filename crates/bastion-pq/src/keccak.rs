const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for round in 0..24 {
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(RHO[i]);
            t = tmp;
        }
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= RC[round];
    }
}

fn absorb_and_squeeze(rate: usize, domain_pad: u8, chunks: &[&[u8]], out: &mut [u8]) {
    let mut state = [0u64; 25];
    let mut block = [0u8; 200];
    let mut pos = 0usize;

    for chunk in chunks {
        let mut idx = 0usize;
        while idx < chunk.len() {
            let take = (rate - pos).min(chunk.len() - idx);
            block[pos..pos + take].copy_from_slice(&chunk[idx..idx + take]);
            pos += take;
            idx += take;
            if pos == rate {
                for i in 0..(rate / 8) {
                    let word = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
                    state[i] ^= word;
                }
                keccak_f1600(&mut state);
                pos = 0;
            }
        }
    }

    for b in &mut block[pos..rate] {
        *b = 0;
    }
    block[pos] = domain_pad;
    block[rate - 1] |= 0x80;
    for i in 0..(rate / 8) {
        let word = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] ^= word;
    }
    keccak_f1600(&mut state);

    let mut out_idx = 0usize;
    while out_idx < out.len() {
        let take = rate.min(out.len() - out_idx);
        for i in 0..take {
            let lane = state[i / 8];
            out[out_idx + i] = ((lane >> ((i % 8) * 8)) & 0xFF) as u8;
        }
        out_idx += take;
        if out_idx < out.len() {
            keccak_f1600(&mut state);
        }
    }
}

pub fn sha3_512_chunks(chunks: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    absorb_and_squeeze(72, 0x06, chunks, &mut out);
    out
}

pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    sha3_512_chunks(&[input])
}

pub fn shake256_chunks(chunks: &[&[u8]], out: &mut [u8]) {
    absorb_and_squeeze(136, 0x1F, chunks, out);
}

pub fn shake256(input: &[u8], out: &mut [u8]) {
    shake256_chunks(&[input], out);
}
