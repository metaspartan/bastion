use crate::hash::bastion_xof;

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
            return Err("OS CSPRNG failure");
        }
    }
    Ok(())
}

#[cfg(unix)]
pub fn fill_os_random(dest: &mut [u8]) -> Result<(), &'static str> {
    use std::fs::File;
    use std::io::Read;
    let mut f = File::open("/dev/urandom").map_err(|_| "OS CSPRNG open failure")?;
    f.read_exact(dest).map_err(|_| "OS CSPRNG read failure")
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
        Ok(Self { seed, counter: 0 })
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        let mut input = [0u8; 72];
        input[..64].copy_from_slice(&self.seed);
        input[64..72].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        let mut block = vec![0u8; out.len() + 64];
        bastion_xof(b"BASTION-DRBG-v1", &input, &mut block);
        out.copy_from_slice(&block[..out.len()]);
        self.seed.copy_from_slice(&block[out.len()..]);
        crate::ct::zeroize_bytes(&mut input);
        crate::ct::zeroize_bytes(&mut block);
    }

    pub fn next_64(&mut self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.fill_bytes(&mut out);
        out
    }
}

impl Drop for BastionDrbg {
    fn drop(&mut self) {
        crate::ct::zeroize_bytes(&mut self.seed);
        self.counter = 0;
    }
}
