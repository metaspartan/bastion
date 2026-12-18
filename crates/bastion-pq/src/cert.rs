use crate::hybrid_sig::{
    self, BastionSigPublicKey, BastionSigSecretKey, BastionSignature, CompactSigPublicKey,
    SelfContainedSignature, HYBRID_SIG_BYTES, HYBRID_SIG_PK_BYTES,
};

pub const CERT_CTX: &[u8] = b"BASTION-X509-PQ-CERT-v3";
pub const CAP_SIGN: u32 = 1 << 0;
pub const CAP_KEY_EXCHANGE: u32 = 1 << 1;
pub const CAP_CA: u32 = 1 << 2;
pub const CAP_ALLOWED_MASK: u32 = CAP_SIGN | CAP_KEY_EXCHANGE | CAP_CA;
pub const CERT_MAX_SUBJECT_BYTES: usize = 4096;
pub const MAX_CERT_CHAIN_DEPTH: usize = 16;

#[derive(Clone)]
pub struct BastionCertificate {
    pub version: u16,
    pub serial: u64,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub capabilities: u32,
    pub subject: String,
    pub subject_sig_pk: CompactSigPublicKey,
    pub subject_kem_pk_hash: [u8; 64],
    pub issuer_sig: SelfContainedSignature,
}

impl BastionCertificate {
    fn tbs_bytes(
        version: u16,
        serial: u64,
        not_before_unix: u64,
        not_after_unix: u64,
        capabilities: u32,
        subject: &str,
        subject_sig_pk: &CompactSigPublicKey,
        subject_kem_pk_hash: &[u8; 64],
    ) -> Vec<u8> {
        let subj_bytes = subject.as_bytes();
        let mut out = Vec::with_capacity(2 + 8 + 8 + 8 + 4 + 4 + subj_bytes.len() + 64 + 64);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&not_before_unix.to_le_bytes());
        out.extend_from_slice(&not_after_unix.to_le_bytes());
        out.extend_from_slice(&capabilities.to_le_bytes());
        out.extend_from_slice(&(subj_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(subj_bytes);
        out.extend_from_slice(&subject_sig_pk.to_bytes());
        out.extend_from_slice(subject_kem_pk_hash);
        out
    }

    fn valid_subject(subject: &str) -> bool {
        !subject.is_empty()
            && subject.len() <= CERT_MAX_SUBJECT_BYTES
            && !subject.chars().any(|c| c.is_control())
    }

    pub fn try_issue_hedged(
        issuer_sk: &BastionSigSecretKey,
        serial: u64,
        not_before_unix: u64,
        not_after_unix: u64,
        capabilities: u32,
        subject: &str,
        subject_sig_pk: CompactSigPublicKey,
        subject_kem_pk_hash: [u8; 64],
        opt_rand: &[u8; 64],
    ) -> Result<Self, &'static str> {
        if not_before_unix > not_after_unix {
            return Err("Inverted certificate validity window");
        }
        if capabilities == 0 || (capabilities & !CAP_ALLOWED_MASK) != 0 {
            return Err("Unknown or empty certificate capability bits");
        }
        if !Self::valid_subject(subject) {
            return Err("Invalid or control-character certificate subject");
        }
        if !hybrid_sig::validate_secret_key(issuer_sk) {
            return Err("Malformed issuer BastionSig-512 secret key");
        }
        Ok(Self::issue_hedged(
            issuer_sk,
            serial,
            not_before_unix,
            not_after_unix,
            capabilities,
            subject,
            subject_sig_pk,
            subject_kem_pk_hash,
            opt_rand,
        ))
    }

    pub fn issue_hedged(
        issuer_sk: &BastionSigSecretKey,
        serial: u64,
        not_before_unix: u64,
        not_after_unix: u64,
        capabilities: u32,
        subject: &str,
        subject_sig_pk: CompactSigPublicKey,
        subject_kem_pk_hash: [u8; 64],
        opt_rand: &[u8; 64],
    ) -> Self {
        let version = 3u16;
        let tbs = Self::tbs_bytes(
            version,
            serial,
            not_before_unix,
            not_after_unix,
            capabilities,
            subject,
            &subject_sig_pk,
            &subject_kem_pk_hash,
        );
        let issuer_sig = hybrid_sig::sign_compact_hedged(issuer_sk, CERT_CTX, &tbs, opt_rand);
        Self {
            version,
            serial,
            not_before_unix,
            not_after_unix,
            capabilities,
            subject: subject.to_string(),
            subject_sig_pk,
            subject_kem_pk_hash,
            issuer_sig,
        }
    }

    pub fn verify_at(
        &self,
        issuer_compact_pk: &CompactSigPublicKey,
        current_unix_time: u64,
    ) -> bool {
        if self.version != 3
            || self.not_before_unix > self.not_after_unix
            || current_unix_time < self.not_before_unix
            || current_unix_time > self.not_after_unix
            || self.capabilities == 0
            || (self.capabilities & !CAP_ALLOWED_MASK) != 0
            || !Self::valid_subject(&self.subject)
        {
            return false;
        }
        let tbs = Self::tbs_bytes(
            self.version,
            self.serial,
            self.not_before_unix,
            self.not_after_unix,
            self.capabilities,
            &self.subject,
            &self.subject_sig_pk,
            &self.subject_kem_pk_hash,
        );
        hybrid_sig::verify_compact(issuer_compact_pk, CERT_CTX, &tbs, &self.issuer_sig)
    }

    pub fn verify_issued_by(
        &self,
        issuer_cert: &BastionCertificate,
        current_unix_time: u64,
    ) -> bool {
        if (issuer_cert.capabilities & CAP_CA) == 0
            || (issuer_cert.capabilities & !CAP_ALLOWED_MASK) != 0
            || (self.capabilities & !issuer_cert.capabilities) != 0
            || issuer_cert.version != 3
            || issuer_cert.not_before_unix > issuer_cert.not_after_unix
            || current_unix_time < issuer_cert.not_before_unix
            || current_unix_time > issuer_cert.not_after_unix
            || self.not_before_unix < issuer_cert.not_before_unix
            || self.not_after_unix > issuer_cert.not_after_unix
            || !Self::valid_subject(&issuer_cert.subject)
            || crate::ct::ct_eq(
                &self.subject_sig_pk.commitment,
                &issuer_cert.subject_sig_pk.commitment,
            )
        {
            return false;
        }
        self.verify_at(&issuer_cert.subject_sig_pk, current_unix_time)
    }

    pub fn verify_chain(
        chain_root_to_leaf: &[BastionCertificate],
        trusted_root_pk: &CompactSigPublicKey,
        current_unix_time: u64,
    ) -> bool {
        if chain_root_to_leaf.is_empty() || chain_root_to_leaf.len() > MAX_CERT_CHAIN_DEPTH {
            return false;
        }
        if !chain_root_to_leaf[0].verify_at(trusted_root_pk, current_unix_time) {
            return false;
        }
        if chain_root_to_leaf.len() > 1 && (chain_root_to_leaf[0].capabilities & CAP_CA) == 0 {
            return false;
        }
        for j in 1..chain_root_to_leaf.len() {
            if crate::ct::ct_eq(
                &chain_root_to_leaf[j].subject_sig_pk.commitment,
                &trusted_root_pk.commitment,
            ) {
                return false;
            }
        }
        for i in 0..chain_root_to_leaf.len() {
            for j in (i + 1)..chain_root_to_leaf.len() {
                if crate::ct::ct_eq(
                    &chain_root_to_leaf[i].subject_sig_pk.commitment,
                    &chain_root_to_leaf[j].subject_sig_pk.commitment,
                ) {
                    return false;
                }
            }
        }
        for i in 1..chain_root_to_leaf.len() {
            if !chain_root_to_leaf[i].verify_issued_by(&chain_root_to_leaf[i - 1], current_unix_time) {
                return false;
            }
        }
        true
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let tbs = Self::tbs_bytes(
            self.version,
            self.serial,
            self.not_before_unix,
            self.not_after_unix,
            self.capabilities,
            &self.subject,
            &self.subject_sig_pk,
            &self.subject_kem_pk_hash,
        );
        let mut out = Vec::with_capacity(4 + tbs.len() + HYBRID_SIG_PK_BYTES + HYBRID_SIG_BYTES);
        out.extend_from_slice(&(tbs.len() as u32).to_le_bytes());
        out.extend_from_slice(&tbs);
        out.extend_from_slice(&self.issuer_sig.full_pk.to_bytes());
        out.extend_from_slice(&self.issuer_sig.sig.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < 4 {
            return Err("Certificate truncated");
        }
        let tbs_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        let expected = 4usize
            .checked_add(tbs_len)
            .and_then(|v| v.checked_add(HYBRID_SIG_PK_BYTES))
            .and_then(|v| v.checked_add(HYBRID_SIG_BYTES))
            .ok_or("Certificate length overflow")?;
        if bytes.len() != expected || tbs_len < 162 {
            return Err("Invalid certificate framing");
        }
        let tbs = &bytes[4..4 + tbs_len];
        let version = u16::from_le_bytes(tbs[0..2].try_into().unwrap());
        if version != 3 {
            return Err("Unsupported certificate version");
        }
        let serial = u64::from_le_bytes(tbs[2..10].try_into().unwrap());
        let not_before_unix = u64::from_le_bytes(tbs[10..18].try_into().unwrap());
        let not_after_unix = u64::from_le_bytes(tbs[18..26].try_into().unwrap());
        if not_before_unix > not_after_unix {
            return Err("Inverted certificate validity window");
        }
        let capabilities = u32::from_le_bytes(tbs[26..30].try_into().unwrap());
        if capabilities == 0 || (capabilities & !CAP_ALLOWED_MASK) != 0 {
            return Err("Unknown or empty certificate capability bits");
        }
        let subj_len = u32::from_le_bytes(tbs[30..34].try_into().unwrap()) as usize;
        if subj_len == 0 || subj_len > CERT_MAX_SUBJECT_BYTES {
            return Err("Invalid certificate subject length");
        }
        let expected_tbs = 34usize
            .checked_add(subj_len)
            .and_then(|v| v.checked_add(128))
            .ok_or("Certificate subject length overflow")?;
        if expected_tbs != tbs_len {
            return Err("Invalid certificate subject length");
        }
        let subject = core::str::from_utf8(&tbs[34..34 + subj_len])
            .map_err(|_| "Invalid UTF-8 subject")?
            .to_string();
        if !Self::valid_subject(&subject) {
            return Err("Control character forbidden in certificate subject");
        }
        let pk_off = 34 + subj_len;
        let subject_sig_pk = CompactSigPublicKey::from_bytes(&tbs[pk_off..pk_off + 64])?;
        let mut subject_kem_pk_hash = [0u8; 64];
        subject_kem_pk_hash.copy_from_slice(&tbs[pk_off + 64..pk_off + 128]);

        let sig_pk_start = 4 + tbs_len;
        let sig_start = sig_pk_start + HYBRID_SIG_PK_BYTES;
        let full_pk = BastionSigPublicKey::from_bytes(&bytes[sig_pk_start..sig_start])?;
        let sig = BastionSignature::from_bytes(&bytes[sig_start..])?;
        Ok(Self {
            version,
            serial,
            not_before_unix,
            not_after_unix,
            capabilities,
            subject,
            subject_sig_pk,
            subject_kem_pk_hash,
            issuer_sig: SelfContainedSignature { full_pk, sig },
        })
    }
}
