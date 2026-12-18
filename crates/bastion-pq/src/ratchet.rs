use crate::aead;
use crate::code_kem::{self, CodeCiphertext, CodePublicKey, CodeSecretKey};
use crate::ct::{ct_all_lt_usize, ct_eq, zeroize_bytes};
use crate::hash::bastion_hash_512_chunks;
use crate::kdf::hkdf_extract;

pub struct BastionRatchetSession {
    root_key: [u8; 64],
    send_chain: [u8; 64],
    recv_chain: [u8; 64],
    epoch: u64,
    send_counter: u64,
    recv_counter: u64,
}

#[derive(Clone)]
pub struct RatchetPacket {
    pub epoch: u64,
    pub counter: u64,
    pub ciphertext_and_tag: Vec<u8>,
}

#[derive(Clone)]
pub struct AuthenticatedRekeyPacket {
    pub epoch: u64,
    pub ct: CodeCiphertext,
    pub auth_tag: [u8; 64],
}

impl BastionRatchetSession {
    pub fn init_pair(shared_secret: &[u8; 64]) -> (Self, Self) {
        let mut root_key = hkdf_extract(b"BASTION-RATCHET-ROOT-v3", shared_secret);
        let mut chain_a2b = hkdf_extract(b"BASTION-RATCHET-A2B-v3", &root_key);
        let mut chain_b2a = hkdf_extract(b"BASTION-RATCHET-B2A-v3", &root_key);
        let initiator = Self {
            root_key,
            send_chain: chain_a2b,
            recv_chain: chain_b2a,
            epoch: 0,
            send_counter: 0,
            recv_counter: 0,
        };
        let responder = Self {
            root_key,
            send_chain: chain_b2a,
            recv_chain: chain_a2b,
            epoch: 0,
            send_counter: 0,
            recv_counter: 0,
        };
        zeroize_bytes(&mut root_key);
        zeroize_bytes(&mut chain_a2b);
        zeroize_bytes(&mut chain_b2a);
        (initiator, responder)
    }

    fn derive_nonce(epoch: u64, counter: u64, dir_tag: &[u8]) -> [u8; 32] {
        let mut h = bastion_hash_512_chunks(
            b"BASTION-RATCHET-NONCE-v3",
            &[dir_tag, &epoch.to_le_bytes(), &counter.to_le_bytes()],
        );
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&h[..32]);
        zeroize_bytes(&mut h);
        nonce
    }

    fn peek_chain(chain: &[u8; 64], counter: u64) -> ([u8; 64], [u8; 64]) {
        let cb = counter.to_le_bytes();
        let msg_key = bastion_hash_512_chunks(b"BASTION-RATCHET-MSGKEY-v3", &[chain, &cb]);
        let next_chain = bastion_hash_512_chunks(b"BASTION-RATCHET-NEXT-v3", &[chain, &cb]);
        (msg_key, next_chain)
    }

    fn advance_chain(chain: &mut [u8; 64], counter: u64) -> [u8; 64] {
        let (msg_key, mut next_chain) = Self::peek_chain(chain, counter);
        zeroize_bytes(chain);
        *chain = next_chain;
        zeroize_bytes(&mut next_chain);
        msg_key
    }

    pub fn try_encrypt_next(
        &mut self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<RatchetPacket, &'static str> {
        let counter = self.send_counter;
        let next_cnt = self
            .send_counter
            .checked_add(1)
            .ok_or("Ratchet send counter exhausted")?;
        self.send_counter = next_cnt;
        let mut msg_key = Self::advance_chain(&mut self.send_chain, counter);
        let nonce = Self::derive_nonce(self.epoch, counter, b"DATA");

        let mut full_aad = Vec::with_capacity(16 + aad.len());
        full_aad.extend_from_slice(&self.epoch.to_le_bytes());
        full_aad.extend_from_slice(&counter.to_le_bytes());
        full_aad.extend_from_slice(aad);

        let ct = aead::encrypt(&msg_key, &nonce, &full_aad, plaintext);
        zeroize_bytes(&mut msg_key);
        Ok(RatchetPacket {
            epoch: self.epoch,
            counter,
            ciphertext_and_tag: ct,
        })
    }

    pub fn encrypt_next(&mut self, aad: &[u8], plaintext: &[u8]) -> RatchetPacket {
        self.try_encrypt_next(aad, plaintext)
            .expect("Ratchet send counter exhausted")
    }

    pub fn decrypt_next(&mut self, aad: &[u8], pkt: &RatchetPacket) -> Result<Vec<u8>, &'static str> {
        if pkt.epoch != self.epoch || pkt.counter != self.recv_counter {
            return Err("Ratchet epoch/counter mismatch or replay detected");
        }
        let (mut msg_key, mut next_chain) = Self::peek_chain(&self.recv_chain, pkt.counter);
        let nonce = Self::derive_nonce(pkt.epoch, pkt.counter, b"DATA");

        let mut full_aad = Vec::with_capacity(16 + aad.len());
        full_aad.extend_from_slice(&pkt.epoch.to_le_bytes());
        full_aad.extend_from_slice(&pkt.counter.to_le_bytes());
        full_aad.extend_from_slice(aad);

        let mut res = aead::decrypt(&msg_key, &nonce, &full_aad, &pkt.ciphertext_and_tag);
        zeroize_bytes(&mut msg_key);
        if res.is_ok() {
            let next_cnt = match self.recv_counter.checked_add(1) {
                Some(v) => v,
                None => {
                    zeroize_bytes(&mut next_chain);
                    if let Ok(ref mut pt) = res {
                        zeroize_bytes(pt);
                    }
                    return Err("Ratchet receive counter exhausted");
                }
            };
            zeroize_bytes(&mut self.recv_chain);
            self.recv_chain = next_chain;
            zeroize_bytes(&mut next_chain);
            self.recv_counter = next_cnt;
        } else {
            zeroize_bytes(&mut next_chain);
        }
        res
    }

    pub fn try_rekey_initiate(
        &mut self,
        peer_code_pk: &CodePublicKey,
        mut seed: [u8; 64],
    ) -> Result<CodeCiphertext, &'static str> {
        if self.epoch == u64::MAX {
            zeroize_bytes(&mut seed);
            return Err("Ratchet epoch counter exhausted");
        }
        if CodePublicKey::from_bytes(&peer_code_pk.to_bytes()).is_err() {
            zeroize_bytes(&mut seed);
            return Err("Malformed peer CodePublicKey in ratchet rekey");
        }
        let (ct, mut fresh_ss) = code_kem::encaps_from_seed(peer_code_pk, seed);
        zeroize_bytes(&mut seed);
        let res = self.apply_rekey(&fresh_ss, true);
        zeroize_bytes(&mut fresh_ss);
        res?;
        Ok(ct)
    }

    pub fn rekey_initiate(
        &mut self,
        peer_code_pk: &CodePublicKey,
        seed: [u8; 64],
    ) -> CodeCiphertext {
        self.try_rekey_initiate(peer_code_pk, seed)
            .expect("Ratchet epoch counter exhausted")
    }

    pub fn try_rekey_respond(
        &mut self,
        my_code_sk: &CodeSecretKey,
        ct: &CodeCiphertext,
    ) -> Result<(), &'static str> {
        if self.epoch == u64::MAX {
            return Err("Ratchet epoch counter exhausted");
        }
        if CodePublicKey::from_bytes(&my_code_sk.pk.to_bytes()).is_err()
            || my_code_sk.y_pos.len() != code_kem::PARAM_OMEGA
            || !ct_all_lt_usize(&my_code_sk.y_pos, code_kem::PARAM_P)
        {
            return Err("Malformed responder CodeSecretKey in ratchet rekey");
        }
        if CodeCiphertext::from_bytes(&ct.to_bytes()).is_err() {
            return Err("Malformed or non-canonical CodeCiphertext in ratchet rekey");
        }
        let mut fresh_ss = code_kem::decaps(my_code_sk, ct);
        let res = self.apply_rekey(&fresh_ss, false);
        zeroize_bytes(&mut fresh_ss);
        res
    }

    pub fn rekey_respond(&mut self, my_code_sk: &CodeSecretKey, ct: &CodeCiphertext) {
        self.try_rekey_respond(my_code_sk, ct)
            .expect("Ratchet epoch counter exhausted");
    }

    pub fn try_rekey_initiate_authenticated(
        &mut self,
        peer_code_pk: &CodePublicKey,
        mut seed: [u8; 64],
    ) -> Result<AuthenticatedRekeyPacket, &'static str> {
        if self.epoch == u64::MAX {
            zeroize_bytes(&mut seed);
            return Err("Ratchet epoch counter exhausted");
        }
        if CodePublicKey::from_bytes(&peer_code_pk.to_bytes()).is_err() {
            zeroize_bytes(&mut seed);
            return Err("Malformed peer CodePublicKey in authenticated ratchet rekey");
        }
        let cur_epoch = self.epoch;
        let (ct, mut fresh_ss) = code_kem::encaps_from_seed(peer_code_pk, seed);
        zeroize_bytes(&mut seed);
        let ct_bytes = ct.to_bytes();
        let peer_pk_bytes = peer_code_pk.to_bytes();
        let auth_tag = bastion_hash_512_chunks(
            b"BASTION-RATCHET-REKEY-MAC-v98",
            &[&self.root_key, &cur_epoch.to_le_bytes(), &peer_pk_bytes, &ct_bytes],
        );
        let res = self.apply_rekey(&fresh_ss, true);
        zeroize_bytes(&mut fresh_ss);
        res?;
        Ok(AuthenticatedRekeyPacket {
            epoch: cur_epoch,
            ct,
            auth_tag,
        })
    }

    pub fn rekey_initiate_authenticated(
        &mut self,
        peer_code_pk: &CodePublicKey,
        seed: [u8; 64],
    ) -> AuthenticatedRekeyPacket {
        self.try_rekey_initiate_authenticated(peer_code_pk, seed)
            .expect("Ratchet epoch counter exhausted")
    }

    pub fn rekey_respond_authenticated(
        &mut self,
        my_code_sk: &CodeSecretKey,
        pkt: &AuthenticatedRekeyPacket,
    ) -> Result<(), &'static str> {
        if pkt.epoch != self.epoch {
            return Err("Ratchet rekey epoch mismatch");
        }
        if self.epoch == u64::MAX {
            return Err("Ratchet epoch counter exhausted");
        }
        let ct_bytes = pkt.ct.to_bytes();
        if CodeCiphertext::from_bytes(&ct_bytes).is_err() {
            return Err("Malformed or non-canonical CodeCiphertext in authenticated ratchet rekey");
        }
        let my_pk_bytes = my_code_sk.pk.to_bytes();
        if CodePublicKey::from_bytes(&my_pk_bytes).is_err()
            || my_code_sk.y_pos.len() != code_kem::PARAM_OMEGA
            || !ct_all_lt_usize(&my_code_sk.y_pos, code_kem::PARAM_P)
        {
            return Err("Malformed responder CodeSecretKey in authenticated ratchet rekey");
        }
        let mut expected_tag = bastion_hash_512_chunks(
            b"BASTION-RATCHET-REKEY-MAC-v98",
            &[&self.root_key, &self.epoch.to_le_bytes(), &my_pk_bytes, &ct_bytes],
        );
        let ok = ct_eq(&pkt.auth_tag, &expected_tag);
        zeroize_bytes(&mut expected_tag);
        if !ok {
            return Err("Forged or tampered ratchet rekey packet rejected");
        }
        let mut fresh_ss = code_kem::decaps(my_code_sk, &pkt.ct);
        let res = self.apply_rekey(&fresh_ss, false);
        zeroize_bytes(&mut fresh_ss);
        res
    }

    fn apply_rekey(&mut self, fresh_ss: &[u8; 64], is_initiator: bool) -> Result<(), &'static str> {
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or("Ratchet epoch counter exhausted")?;
        let mut next_root = bastion_hash_512_chunks(
            b"BASTION-RATCHET-REKEY-v3",
            &[&self.root_key, fresh_ss, &self.epoch.to_le_bytes()],
        );
        let mut chain_a2b = hkdf_extract(b"BASTION-RATCHET-A2B-v3", &next_root);
        let mut chain_b2a = hkdf_extract(b"BASTION-RATCHET-B2A-v3", &next_root);
        zeroize_bytes(&mut self.root_key);
        zeroize_bytes(&mut self.send_chain);
        zeroize_bytes(&mut self.recv_chain);
        self.root_key = next_root;
        if is_initiator {
            self.send_chain = chain_a2b;
            self.recv_chain = chain_b2a;
        } else {
            self.send_chain = chain_b2a;
            self.recv_chain = chain_a2b;
        }
        zeroize_bytes(&mut next_root);
        zeroize_bytes(&mut chain_a2b);
        zeroize_bytes(&mut chain_b2a);
        self.epoch = next_epoch;
        self.send_counter = 0;
        self.recv_counter = 0;
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

impl Drop for BastionRatchetSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.root_key);
        zeroize_bytes(&mut self.send_chain);
        zeroize_bytes(&mut self.recv_chain);
    }
}

impl core::fmt::Debug for BastionRatchetSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "BastionRatchetSession(epoch={}, send={}, recv={}, [KEYS REDACTED])",
            self.epoch, self.send_counter, self.recv_counter
        )
    }
}
