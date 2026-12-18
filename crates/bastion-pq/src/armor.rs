use crate::ct::{ct_barrier_u8, ct_eq, zeroize_bytes};
use crate::hash::bastion_hash_512_chunks;

const ARMOR_MAGIC: &[u8; 4] = b"BPQ3";

#[inline(always)]
fn ct_in_range_u8(x: u8, lo: u8, hi: u8) -> u8 {
    let v = ct_barrier_u8(x) as u16;
    let ge_lo = 1u16 ^ (v.wrapping_sub(lo as u16) >> 15);
    let le_hi = 1u16 ^ ((hi as u16).wrapping_sub(v) >> 15);
    ct_barrier_u8(0u8.wrapping_sub((ge_lo & le_hi) as u8))
}

#[inline(always)]
fn ct_b64_encode_6bit(idx: u8) -> u8 {
    let x = ct_barrier_u8(idx & 0x3F);
    let m_upper = ct_in_range_u8(x, 0, 25);
    let m_lower = ct_in_range_u8(x, 26, 51);
    let m_digit = ct_in_range_u8(x, 52, 61);
    let m_plus = ct_in_range_u8(x, 62, 62);
    let m_slash = ct_in_range_u8(x, 63, 63);
    (x.wrapping_add(b'A') & m_upper)
        | (x.wrapping_add(b'a'.wrapping_sub(26)) & m_lower)
        | (x.wrapping_sub(52).wrapping_add(b'0') & m_digit)
        | (b'+' & m_plus)
        | (b'/' & m_slash)
}

#[inline(never)]
pub fn ct_b64_encode_6bit_for_audit(idx: u8) -> u8 {
    ct_b64_encode_6bit(idx)
}

#[inline(always)]
fn ct_b64_decode_char(c: u8) -> (u8, u8) {
    let x = ct_barrier_u8(c);
    let m_upper = ct_in_range_u8(x, b'A', b'Z');
    let m_lower = ct_in_range_u8(x, b'a', b'z');
    let m_digit = ct_in_range_u8(x, b'0', b'9');
    let m_plus = ct_in_range_u8(x, b'+', b'+');
    let m_slash = ct_in_range_u8(x, b'/', b'/');
    let val = (x.wrapping_sub(b'A') & m_upper)
        | (x.wrapping_sub(b'a').wrapping_add(26) & m_lower)
        | (x.wrapping_sub(b'0').wrapping_add(52) & m_digit)
        | (62u8 & m_plus)
        | (63u8 & m_slash);
    let valid = m_upper | m_lower | m_digit | m_plus | m_slash;
    (val, valid)
}

#[inline(never)]
pub fn ct_b64_decode_char_for_audit(c: u8) -> u16 {
    let (v, m) = ct_b64_decode_char(c);
    (v as u16) | ((m as u16) << 8)
}

pub fn base64_encode(input: &[u8]) -> String {
    let mut out_bytes = Vec::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let has1 = i + 1 < input.len();
        let has2 = i + 2 < input.len();
        let b1 = if has1 { input[i + 1] as u32 } else { 0 };
        let b2 = if has2 { input[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out_bytes.push(ct_b64_encode_6bit(((triple >> 18) & 0x3F) as u8));
        out_bytes.push(ct_b64_encode_6bit(((triple >> 12) & 0x3F) as u8));
        if has1 {
            out_bytes.push(ct_b64_encode_6bit(((triple >> 6) & 0x3F) as u8));
        } else {
            out_bytes.push(b'=');
        }
        if has2 {
            out_bytes.push(ct_b64_encode_6bit((triple & 0x3F) as u8));
        } else {
            out_bytes.push(b'=');
        }
        i += 3;
    }
    String::from_utf8(out_bytes).unwrap()
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let mut clean = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !b.is_ascii_whitespace() {
            clean.push(b);
        }
    }
    if clean.len() % 4 != 0 {
        zeroize_bytes(&mut clean);
        return Err("Invalid Base64 length");
    }
    let total_chunks = clean.len() / 4;
    let mut out = Vec::with_capacity(total_chunks * 3);
    let mut bad_char: u8 = 0;
    let mut bad_trail: u8 = 0;
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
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
        let (v0_u8, ok0) = ct_b64_decode_char(chunk[0]);
        let (v1_u8, ok1) = ct_b64_decode_char(chunk[1]);
        let (v2_raw, ok2) = ct_b64_decode_char(chunk[2]);
        let (v3_raw, ok3) = ct_b64_decode_char(chunk[3]);
        bad_char |= (!ok0) | (!ok1);
        let pad2_mask = ct_barrier_u8(0u8.wrapping_sub(pad2 as u8));
        let pad3_mask = ct_barrier_u8(0u8.wrapping_sub(pad3 as u8));
        bad_char |= (!ok2) & (!pad2_mask);
        bad_char |= (!ok3) & (!pad3_mask);
        bad_trail |= (v1_u8 & 0x0F) & pad2_mask;
        bad_trail |= (v2_raw & 0x03) & pad3_mask & (!pad2_mask);
        let v0 = v0_u8 as u32;
        let v1 = v1_u8 as u32;
        let v2 = (v2_raw & (!pad2_mask)) as u32;
        let v3 = (v3_raw & (!pad3_mask)) as u32;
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
    if ct_barrier_u8(bad_char) != 0 {
        zeroize_bytes(&mut out);
        return Err("Invalid Base64 character");
    }
    if ct_barrier_u8(bad_trail) != 0 {
        zeroize_bytes(&mut out);
        return Err("Non-canonical Base64 trailing bits");
    }
    Ok(out)
}

pub fn try_encode_pem(label: &str, payload: &[u8]) -> Result<String, &'static str> {
    if !valid_pem_label(label) {
        return Err("Invalid PEM label");
    }
    Ok(encode_pem(label, payload))
}

pub fn encode_pem(label: &str, payload: &[u8]) -> String {
    assert!(valid_pem_label(label), "Invalid PEM label");
    let label_len = (label.len() as u64).to_le_bytes();
    let mut checksum = bastion_hash_512_chunks(
        b"BASTION-ARMOR-CHK-v98",
        &[&label_len, label.as_bytes(), payload],
    );
    let mut frame = Vec::with_capacity(4 + payload.len() + 16);
    frame.extend_from_slice(ARMOR_MAGIC);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&checksum[..16]);
    zeroize_bytes(&mut checksum);

    let mut b64 = base64_encode(&frame);
    zeroize_bytes(&mut frame);
    let line_breaks = b64.len().div_ceil(64);
    let exact_len = 11 + label.len() + 6 + b64.len() + line_breaks + 9 + label.len() + 6;
    let mut pem = String::with_capacity(exact_len);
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
