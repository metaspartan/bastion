use crate::ct::{ct_eq, zeroize_bytes};
use crate::hash::bastion_hash_512_chunks;

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ARMOR_MAGIC: &[u8; 4] = b"BPQ3";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ALPHA[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_ALPHA[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(B64_ALPHA[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() % 4 != 0 {
        zeroize_bytes(&mut clean);
        return Err("Invalid Base64 length");
    }
    let total_chunks = clean.len() / 4;
    let mut out = Vec::with_capacity(total_chunks * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let v0 = match b64_val(chunk[0]) {
            Some(v) => v as u32,
            None => {
                zeroize_bytes(&mut clean);
                zeroize_bytes(&mut out);
                return Err("Invalid Base64 character");
            }
        };
        let v1 = match b64_val(chunk[1]) {
            Some(v) => v as u32,
            None => {
                zeroize_bytes(&mut clean);
                zeroize_bytes(&mut out);
                return Err("Invalid Base64 character");
            }
        };
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            zeroize_bytes(&mut clean);
            zeroize_bytes(&mut out);
            return Err("Non-canonical Base64 padding before end");
        }
        if pad2 && !pad3 {
            zeroize_bytes(&mut clean);
            zeroize_bytes(&mut out);
            return Err("Malformed Base64 padding");
        }
        let v2 = if pad2 {
            if (v1 & 0x0F) != 0 {
                zeroize_bytes(&mut clean);
                zeroize_bytes(&mut out);
                return Err("Non-canonical Base64 trailing bits");
            }
            0
        } else {
            match b64_val(chunk[2]) {
                Some(v) => v as u32,
                None => {
                    zeroize_bytes(&mut clean);
                    zeroize_bytes(&mut out);
                    return Err("Invalid Base64 character");
                }
            }
        };
        let v3 = if pad3 {
            if !pad2 && (v2 & 0x03) != 0 {
                zeroize_bytes(&mut clean);
                zeroize_bytes(&mut out);
                return Err("Non-canonical Base64 trailing bits");
            }
            0
        } else {
            match b64_val(chunk[3]) {
                Some(v) => v as u32,
                None => {
                    zeroize_bytes(&mut clean);
                    zeroize_bytes(&mut out);
                    return Err("Invalid Base64 character");
                }
            }
        };
        let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    zeroize_bytes(&mut clean);
    Ok(out)
}

pub fn try_encode_pem(label: &str, payload: &[u8]) -> Result<String, &'static str> {
    if !valid_pem_label(label) {
        return Err("Invalid PEM label");
    }
    Ok(encode_pem(label, payload))
}

pub fn encode_pem(label: &str, payload: &[u8]) -> String {
    let label_len = (label.len() as u64).to_le_bytes();
    let checksum = bastion_hash_512_chunks(
        b"BASTION-ARMOR-CHK-v98",
        &[&label_len, label.as_bytes(), payload],
    );
    let mut frame = Vec::with_capacity(4 + payload.len() + 16);
    frame.extend_from_slice(ARMOR_MAGIC);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&checksum[..16]);

    let mut b64 = base64_encode(&frame);
    zeroize_bytes(&mut frame);
    let mut pem = String::new();
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(core::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    unsafe {
        zeroize_bytes(b64.as_bytes_mut());
    }
    pem
}

fn valid_pem_label(label: &str) -> bool {
    !label.is_empty()
        && !label.contains("-----")
        && label
            .bytes()
            .all(|b| b >= 0x20 && b <= 0x7E)
}

pub fn decode_pem(expected_label: &str, pem: &str) -> Result<Vec<u8>, &'static str> {
    if !valid_pem_label(expected_label) {
        return Err("Invalid PEM label");
    }
    let trimmed = pem.trim();
    let begin_hdr = format!("-----BEGIN {}-----", expected_label);
    let end_hdr = format!("-----END {}-----", expected_label);
    if trimmed.len() < begin_hdr.len() + end_hdr.len()
        || !trimmed.starts_with(&begin_hdr)
        || !trimmed.ends_with(&end_hdr)
    {
        return Err("Invalid PEM framing");
    }
    let body = &trimmed[begin_hdr.len()..trimmed.len() - end_hdr.len()];
    if body.contains("-----BEGIN ") || body.contains("-----END ") {
        return Err("Smuggled nested PEM header");
    }
    let mut frame = base64_decode(body)?;
    if frame.len() < 20 || &frame[0..4] != ARMOR_MAGIC {
        zeroize_bytes(&mut frame);
        return Err("Invalid BastionPQ armor header");
    }
    let payload_end = frame.len() - 16;
    let mut payload = frame[4..payload_end].to_vec();
    let chk = &frame[payload_end..];
    let label_len = (expected_label.len() as u64).to_le_bytes();
    let mut expected = bastion_hash_512_chunks(
        b"BASTION-ARMOR-CHK-v98",
        &[&label_len, expected_label.as_bytes(), &payload],
    );
    let ok = ct_eq(chk, &expected[..16]);
    zeroize_bytes(&mut frame);
    zeroize_bytes(&mut expected);
    if !ok {
        zeroize_bytes(&mut payload);
        return Err("BastionPQ armor checksum mismatch");
    }
    Ok(payload)
}
