use crate::ct::{zeroize_bytes, zeroize_u32};

const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
    zeroize_u32(&mut permuted);
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);
    permute(&mut block);
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
    }
    zeroize_u32(&mut block);
    state
}

fn first_8_words(mut out: [u32; 16]) -> [u32; 8] {
    let res = [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]];
    zeroize_u32(&mut out);
    res
}

fn words_from_le_bytes(bytes: &[u8; 64]) -> [u32; 16] {
    let mut out = [0u32; 16];
    for i in 0..16 {
        out[i] = u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    out
}

#[derive(Clone)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Drop for Output {
    fn drop(&mut self) {
        zeroize_u32(&mut self.input_cv);
        zeroize_u32(&mut self.block_words);
    }
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_output_bytes(&self, out_slice: &mut [u8]) {
        let mut output_block_counter = 0u64;
        for out_block in out_slice.chunks_mut(64) {
            let mut words = compress(
                &self.input_cv,
                &self.block_words,
                output_block_counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, out_word) in words.iter().zip(out_block.chunks_mut(4)) {
                let bytes = word.to_le_bytes();
                out_word.copy_from_slice(&bytes[..out_word.len()]);
            }
            zeroize_u32(&mut words);
            output_block_counter += 1;
        }
    }

    fn root_output_bytes_xor(&self, out_slice: &mut [u8]) {
        let mut output_block_counter = 0u64;
        for out_block in out_slice.chunks_mut(64) {
            let mut words = compress(
                &self.input_cv,
                &self.block_words,
                output_block_counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (word, out_word) in words.iter().zip(out_block.chunks_mut(4)) {
                let bytes = word.to_le_bytes();
                for k in 0..out_word.len() {
                    out_word[k] ^= bytes[k];
                }
            }
            zeroize_u32(&mut words);
            output_block_counter += 1;
        }
    }
}

struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl Drop for ChunkState {
    fn drop(&mut self) {
        zeroize_u32(&mut self.cv);
        zeroize_bytes(&mut self.block);
    }
}

impl ChunkState {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            block: [0u8; BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len as usize == BLOCK_LEN {
                let mut block_words = words_from_le_bytes(&self.block);
                self.cv = first_8_words(compress(
                    &self.cv,
                    &block_words,
                    self.chunk_counter,
                    BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                zeroize_u32(&mut block_words);
                self.blocks_compressed += 1;
                zeroize_bytes(&mut self.block);
                self.block_len = 0;
            }
            let want = BLOCK_LEN - (self.block_len as usize);
            let take = want.min(input.len());
            self.block[self.block_len as usize..self.block_len as usize + take]
                .copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        let block_words = words_from_le_bytes(&self.block);
        Output {
            input_cv: self.cv,
            block_words,
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(
    left_cv: &[u32; 8],
    right_cv: &[u32; 8],
    key_words: &[u32; 8],
    flags: u32,
) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(left_cv);
    block_words[8..].copy_from_slice(right_cv);
    Output {
        input_cv: *key_words,
        block_words,
        counter: 0,
        block_len: BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

fn parent_cv(left_cv: &[u32; 8], right_cv: &[u32; 8], key_words: &[u32; 8], flags: u32) -> [u32; 8] {
    parent_output(left_cv, right_cv, key_words, flags).chaining_value()
}

pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Drop for Blake3Hasher {
    fn drop(&mut self) {
        zeroize_u32(&mut self.key_words);
        for cv in &mut self.cv_stack {
            zeroize_u32(cv);
        }
    }
}

impl Blake3Hasher {
    pub fn new() -> Self {
        Self {
            chunk_state: ChunkState::new(IV, 0, 0),
            key_words: IV,
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
            flags: 0,
        }
    }

    fn push_stack(&mut self, cv: &[u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = *cv;
        self.cv_stack_len += 1;
    }

    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        let idx = self.cv_stack_len as usize;
        let cv = self.cv_stack[idx];
        zeroize_u32(&mut self.cv_stack[idx]);
        cv
    }

    fn add_chunk_cv(&mut self, new_cv: &mut [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let mut left = self.pop_stack();
            let mut merged = parent_cv(&left, new_cv, &self.key_words, self.flags);
            *new_cv = merged;
            zeroize_u32(&mut merged);
            zeroize_u32(&mut left);
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
        zeroize_u32(new_cv);
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == CHUNK_LEN {
                let mut chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_cv(&mut chunk_cv, total_chunks);
                zeroize_u32(&mut chunk_cv);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }
            let want = CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    pub fn finalize_xof(&self, out: &mut [u8]) {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = self.cv_stack_len as usize;
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            let mut right_cv = output.chaining_value();
            output = parent_output(
                &self.cv_stack[parent_nodes_remaining],
                &right_cv,
                &self.key_words,
                self.flags,
            );
            zeroize_u32(&mut right_cv);
        }
        output.root_output_bytes(out);
    }
    pub fn finalize_xof_xor(&self, out: &mut [u8]) {
        let mut output = self.chunk_state.output();
        let mut parent_nodes_remaining = self.cv_stack_len as usize;
        while parent_nodes_remaining > 0 {
            parent_nodes_remaining -= 1;
            let mut right_cv = output.chaining_value();
            output = parent_output(
                &self.cv_stack[parent_nodes_remaining],
                &right_cv,
                &self.key_words,
                self.flags,
            );
            zeroize_u32(&mut right_cv);
        }
        output.root_output_bytes_xor(out);
    }
}

pub fn blake3_xof_chunks(chunks: &[&[u8]], out: &mut [u8]) {
    let single_chunk = chunks
        .iter()
        .try_fold(0usize, |acc, c| acc.checked_add(c.len()))
        .is_some_and(|total| total <= CHUNK_LEN);
    if single_chunk {
        let mut cs = ChunkState::new(IV, 0, 0);
        for c in chunks {
            cs.update(c);
        }
        cs.output().root_output_bytes(out);
        return;
    }
    let mut h = Blake3Hasher::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize_xof(out);
}

pub fn blake3_xof_chunks_xor(chunks: &[&[u8]], out: &mut [u8]) {
    let single_chunk = chunks
        .iter()
        .try_fold(0usize, |acc, c| acc.checked_add(c.len()))
        .is_some_and(|total| total <= CHUNK_LEN);
    if single_chunk {
        let mut cs = ChunkState::new(IV, 0, 0);
        for c in chunks {
            cs.update(c);
        }
        cs.output().root_output_bytes_xor(out);
        return;
    }
    let mut h = Blake3Hasher::new();
    for c in chunks {
        h.update(c);
    }
    h.finalize_xof_xor(out);
}

pub fn blake3_512_chunks(chunks: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    blake3_xof_chunks(chunks, &mut out);
    out
}

pub fn blake3_256(input: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    blake3_xof_chunks(&[input], &mut out);
    out
}
