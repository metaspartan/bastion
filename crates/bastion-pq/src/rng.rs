use crate::ct::zeroize_bytes;
use crate::hash::{bastion_hash_512_chunks, bastion_xof};

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        hAlgorithm: *mut core::ffi::c_void,
        pbBuffer: *mut u8,
        cbBuffer: u32,
        dwFlags: u32,
    ) -> i32;
}

#[cfg(windows)]
pub fn fill_os_random(dest: &mut [u8]) -> Result<(), &'static str> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    for chunk in dest.chunks_mut(u32::MAX as usize) {
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            zeroize_bytes(dest);
            return Err("OS CSPRNG failure");
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn fill_os_random(dest: &mut [u8]) -> Result<(), &'static str> {
    if dest.is_empty() {
        return Ok(());
    }
    use std::fs::File;
    use std::io::Read;
    let mut f = File::open("/dev/urandom").map_err(|_| {
        zeroize_bytes(dest);
        "OS CSPRNG open failure"
    })?;
    if f.read_exact(dest).is_err() {
        zeroize_bytes(dest);
        return Err("OS CSPRNG read failure");
    }
    Ok(())
}

pub struct BastionDrbg {
    seed: [u8; 64],
    counter: u64,
}

impl BastionDrbg {
    pub fn from_seed(seed: [u8; 64]) -> Self {
        Self { seed, counter: 0 }
    }

    pub fn from_os() -> Result<Self, &'static str> {
        let mut seed = [0u8; 64];
        fill_os_random(&mut seed)?;
        let drbg = Self { seed, counter: 0 };
        zeroize_bytes(&mut seed);
        Ok(drbg)
    }

    pub fn reseed(&mut self, extra_entropy: &[u8]) {
        let mut next = bastion_hash_512_chunks(
            b"BASTION-DRBG-RESEED-v95",
            &[&self.seed, &self.counter.to_le_bytes(), extra_entropy],
        );
        zeroize_bytes(&mut self.seed);
        self.seed = next;
        zeroize_bytes(&mut next);
        self.counter = self.counter.wrapping_add(1);
    }

    pub fn reseed_from_os(&mut self) -> Result<(), &'static str> {
        let mut fresh = [0u8; 64];
        fill_os_random(&mut fresh)?;
        self.reseed(&fresh);
        zeroize_bytes(&mut fresh);
        Ok(())
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut input = [0u8; 72];
        input[..64].copy_from_slice(&self.seed);
        input[64..72].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let total_len = out.len().checked_add(64).expect("DRBG output length overflow");
        let mut block = vec![0u8; total_len];
        bastion_xof(b"BASTION-DRBG-v1", &input, &mut block);
        out.copy_from_slice(&block[..out.len()]);
        self.seed.copy_from_slice(&block[out.len()..]);
        zeroize_bytes(&mut input);
        zeroize_bytes(&mut block);
    }

    pub fn next_64(&mut self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.fill_bytes(&mut out);
        out
    }
}

impl Drop for BastionDrbg {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.seed);
        self.counter = 0;
    }
}

impl core::fmt::Debug for BastionDrbg {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BastionDrbg(counter={}, [REDACTED])", self.counter)
    }
}
