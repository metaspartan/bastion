use crate::ct::ct_eq;
use crate::hash::bastion_hash_512_chunks;

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ARMOR_MAGIC: &[u8; 4] = b"BPQ3";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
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
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() % 4 != 0 {
        return Err("Invalid Base64 length");
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let v0 = b64_val(chunk[0]).ok_or("Invalid Base64 character")? as u32;
        let v1 = b64_val(chunk[1]).ok_or("Invalid Base64 character")? as u32;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let v2 = if pad2 {
            0
        } else {
            b64_val(chunk[2]).ok_or("Invalid Base64 character")? as u32
        };
        let v3 = if pad3 {
            0
        } else {
            b64_val(chunk[3]).ok_or("Invalid Base64 character")? as u32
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
    Ok(out)
}

pub fn encode_pem(label: &str, payload: &[u8]) -> String {
    let checksum = bastion_hash_512_chunks(b"BASTION-ARMOR-CHK-v3", &[label.as_bytes(), payload]);
    let mut frame = Vec::with_capacity(4 + payload.len() + 16);
    frame.extend_from_slice(ARMOR_MAGIC);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&checksum[..16]);

    let b64 = base64_encode(&frame);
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
    pem
}

pub fn decode_pem(expected_label: &str, pem: &str) -> Result<Vec<u8>, &'static str> {
    let begin_hdr = format!("-----BEGIN {}-----", expected_label);
    let end_hdr = format!("-----END {}-----", expected_label);
    let start = pem.find(&begin_hdr).ok_or("Missing PEM BEGIN header")? + begin_hdr.len();
    let end = pem.find(&end_hdr).ok_or("Missing PEM END footer")?;
    if end < start {
        return Err("Malformed PEM block");
    }
    let frame = base64_decode(&pem[start..end])?;
    if frame.len() < 20 || &frame[0..4] != ARMOR_MAGIC {
        return Err("Invalid BastionPQ armor header");
    }
    let payload = &frame[4..frame.len() - 16];
    let chk = &frame[frame.len() - 16..];
    let expected =
        bastion_hash_512_chunks(b"BASTION-ARMOR-CHK-v3", &[expected_label.as_bytes(), payload]);
    if !ct_eq(chk, &expected[..16]) {
        return Err("BastionPQ armor checksum mismatch");
    }
    Ok(payload.to_vec())
}
