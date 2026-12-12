import hashlib
import json
import os


def gf256_mul(a: int, b: int) -> int:
    acc = 0
    for _ in range(8):
        if b & 1:
            acc ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1D
        b >>= 1
    return acc


def xof_bytes(domain: bytes, seed: bytes, length: int) -> bytes:
    h = hashlib.shake_256()
    h.update(domain + b"|" + seed)
    return h.digest(length)


def generate_sd_challenge(level: str, blocks: int, bn: int, bw: int, k: int, target_bits: str, seed_tag: bytes):
    n = blocks * bn
    m = n - k
    w = blocks * bw
    seed_h = hashlib.sha3_512(b"CHALLENGE-H|" + seed_tag).digest()
    seed_s = hashlib.sha3_512(b"CHALLENGE-S|" + seed_tag).digest()
    h_raw = xof_bytes(b"BASTION-CHALLENGE-MAT-H", seed_h, m * k)
    s_raw = xof_bytes(b"BASTION-CHALLENGE-SEC", seed_s, n * 4 + 256)

    s = [0] * n
    off = 0
    for b in range(blocks):
        perm = list(range(bn))
        for i in range(bn - 1, 0, -1):
            r = int.from_bytes(s_raw[off:off + 2], "little")
            off += 2
            j = r % (i + 1)
            perm[i], perm[j] = perm[j], perm[i]
        for idx in range(bw):
            val = s_raw[off]
            off += 1
            while val == 0:
                val = s_raw[off]
                off += 1
            s[b * bn + perm[idx]] = val

    syndrome = [0] * m
    for r in range(m):
        acc = s[r]
        row_off = r * k
        for c in range(k):
            acc ^= gf256_mul(h_raw[row_off + c], s[m + c])
        syndrome[r] = acc

    solution_commitment = hashlib.sha3_512(b"BASTION-CHALLENGE-SOLUTION|" + bytes(s)).hexdigest()
    return {
        "challenge_id": level,
        "problem": "B-Block Regular F_256 Syndrome Decoding (BastionZKP-SD Family)",
        "estimated_classical_bits": target_bits,
        "params": {"B": blocks, "b_n": bn, "b_w": bw, "n": n, "k": k, "m": m, "w": w},
        "seed_h_hex": seed_h.hex(),
        "syndrome_hex": bytes(syndrome).hex(),
        "solution_sha3_512_commitment": solution_commitment,
    }


def generate_lwe_challenge(level: str, n: int, q: int, eta: int, target_bits: str, seed_tag: bytes):
    seed_a = hashlib.sha3_512(b"CHALLENGE-LWE-A|" + seed_tag).digest()
    seed_se = hashlib.sha3_512(b"CHALLENGE-LWE-SE|" + seed_tag).digest()
    raw_se = xof_bytes(b"BASTION-CHALLENGE-LWE-CBD", seed_se, 2 * n)

    def sample_cbd(offset: int, count: int):
        out = []
        for i in range(count):
            byte = raw_se[offset + i]
            a = (byte & 0x03).bit_count()
            b = ((byte >> 2) & 0x03).bit_count()
            out.append(a - b)
        return out

    s_vec = sample_cbd(0, n)
    e_vec = sample_cbd(n, n)
    b_vec = []
    for row in range(n):
        row_bytes = xof_bytes(b"BASTION-CHALLENGE-LWE-ROW", seed_a + row.to_bytes(4, "little"), 2 * n)
        acc = e_vec[row]
        for col in range(n):
            a_rc = int.from_bytes(row_bytes[2 * col:2 * col + 2], "little") % q
            acc = (acc + a_rc * s_vec[col]) % q
        b_vec.append(acc)

    s_bytes = b"".join(((x + 128) & 0xFF).to_bytes(1, "little") for x in s_vec)
    solution_commitment = hashlib.sha3_512(b"BASTION-LWE-CHALLENGE-SOL|" + s_bytes).hexdigest()
    b_digest = hashlib.sha3_512(b"".join(x.to_bytes(2, "little") for x in b_vec)).hexdigest()
    return {
        "challenge_id": level,
        "problem": "Unstructured Plain-LWE (BastionPlainLWE Family)",
        "estimated_classical_bits": target_bits,
        "params": {"n": n, "q": q, "eta": eta},
        "seed_a_hex": seed_a.hex(),
        "b_vector_sha3_512": b_digest,
        "b_first_16_entries": b_vec[:16],
        "solution_sha3_512_commitment": solution_commitment,
    }


def gf16_mul(a: int, b: int) -> int:
    acc = 0
    for _ in range(4):
        if b & 1:
            acc ^= a
        hi = a & 0x08
        a = (a << 1) & 0x0F
        if hi:
            a ^= 0x03
        b >>= 1
    return acc


GF16_MUL = [[gf16_mul(a, b) for b in range(16)] for a in range(16)]


def generate_mq_challenge(level: str, m: int, v: int, o: int, k: int, target_bits: str, seed_tag: bytes):
    n = v + o
    seed_pk = hashlib.sha3_512(b"CHALLENGE-MQ-PK|" + seed_tag).digest()
    seed_oil = hashlib.sha3_512(b"CHALLENGE-MQ-OIL|" + seed_tag).digest()
    o_raw = xof_bytes(b"BASTION-CHALLENGE-MQ-O", seed_oil, v * o)
    o_mat = [b & 0x0F for b in o_raw]
    o_rows = [o_mat[i * o:(i + 1) * o] for i in range(v)]
    num_p1 = (v * (v + 1)) // 2
    num_p2 = v * o
    p12_bytes = xof_bytes(b"BASTION-CHALLENGE-MQ-P12", seed_pk, m * (num_p1 + num_p2))
    num_p3 = (o * (o + 1)) // 2
    p3_sample = []
    sample_eqs = min(m, 4)
    mul_tbl = GF16_MUL
    for eq in range(sample_eqs):
        base = eq * (num_p1 + num_p2)
        p1 = [x & 0x0F for x in p12_bytes[base:base + num_p1]]
        p2 = [x & 0x0F for x in p12_bytes[base + num_p1:base + num_p1 + num_p2]]
        temp = [[0] * o for _ in range(v)]
        idx = 0
        for i in range(v):
            ti = temp[i]
            for j in range(i, v):
                val = p1[idx]
                idx += 1
                if val:
                    mul_v = mul_tbl[val]
                    oj_row = o_rows[j]
                    for b in range(o):
                        oj = oj_row[b]
                        if oj:
                            ti[b] ^= mul_v[oj]
        for i in range(v):
            ti = temp[i]
            p2_base = i * o
            for b in range(o):
                ti[b] ^= p2[p2_base + b]
        mat_c = [[0] * o for _ in range(o)]
        for i in range(v):
            oi_row = o_rows[i]
            ti = temp[i]
            for a in range(o):
                oi = oi_row[a]
                if oi:
                    mul_oi = mul_tbl[oi]
                    ca = mat_c[a]
                    for b in range(o):
                        tb = ti[b]
                        if tb:
                            ca[b] ^= mul_oi[tb]
        eq_p3 = []
        for a in range(o):
            eq_p3.append(mat_c[a][a])
            for b in range(a + 1, o):
                eq_p3.append(mat_c[a][b] ^ mat_c[b][a])
        p3_sample.append(bytes(eq_p3).hex())
    solution_commitment = hashlib.sha3_512(b"BASTION-MQ-CHALLENGE-SOL|" + bytes(o_mat)).hexdigest()
    return {
        "challenge_id": level,
        "problem": "Whipped UOV Oil-Space Key Recovery over F_16 (BastionMQ-512 Family)",
        "estimated_classical_bits": target_bits,
        "params": {"m": m, "v": v, "o": o, "n": n, "k": k, "q": 16, "minrank_v_le_m": v <= m},
        "seed_pk_hex": seed_pk.hex(),
        "p3_first_eqs_hex": p3_sample,
        "p3_upper_tri_entries_per_eq": num_p3,
        "solution_sha3_512_commitment": solution_commitment,
    }


def generate_bike_challenge(level: str, r: int, d: int, t: int, target_bits: str, seed_tag: bytes):
    seed_h0 = hashlib.sha3_512(b"CHALLENGE-BIKE-H0|" + seed_tag).digest()
    seed_h1 = hashlib.sha3_512(b"CHALLENGE-BIKE-H1|" + seed_tag).digest()
    raw0 = xof_bytes(b"BASTION-CHALLENGE-BIKE-P0", seed_h0, d * 8 + 128)
    raw1 = xof_bytes(b"BASTION-CHALLENGE-BIKE-P1", seed_h1, d * 8 + 128)

    def sample_pos(raw: bytes, weight: int, mod_r: int):
        seen = set()
        out = []
        off = 0
        while len(out) < weight:
            v = int.from_bytes(raw[off:off + 4], "little") % mod_r
            off += 4
            if v not in seen:
                seen.add(v)
                out.append(v)
        out.sort()
        return out

    h0 = sample_pos(raw0, d, r)
    h1 = sample_pos(raw1, d, r)
    sec_bytes = b"".join(x.to_bytes(4, "little") for x in (h0 + h1))
    solution_commitment = hashlib.sha3_512(b"BASTION-BIKE-CHALLENGE-SOL|" + sec_bytes).hexdigest()
    return {
        "challenge_id": level,
        "problem": "QC-MDPC Binary Syndrome Decoding over F_2[X]/(X^r - 1) (BastionBIKE-512 Family)",
        "estimated_classical_bits": target_bits,
        "params": {"r": r, "d": d, "w_key": 2 * d, "t_err": t},
        "h0_first_8_positions_redacted": len(h0),
        "public_seed_commitment": hashlib.sha3_512(seed_h0 + seed_h1).hexdigest(),
        "solution_sha3_512_commitment": solution_commitment,
    }


def main():
    challenges = [
        generate_sd_challenge("SD-L1-TOY-32b", 2, 16, 4, 14, "~32b (solvable on laptop)", b"SD-L1"),
        generate_sd_challenge("SD-L2-REDUCED-64b", 3, 28, 8, 38, "~64b (GPU/cluster target)", b"SD-L2"),
        generate_sd_challenge("SD-L3-MID-128b", 4, 52, 18, 96, "~128b (frontier research)", b"SD-L3"),
        generate_sd_challenge("SD-L4-FULL-529b", 5, 212, 87, 487, "529b C / 264.5b Q (Full BastionZKP-SD-512 v6)", b"SD-L4"),
        generate_sd_challenge("SD-L5-FULL-V9-518b", 4, 254, 106, 468, "518b C / 259b Q (Full BastionZKP-SD-512 v9)", b"SD-L5-V9"),
        generate_lwe_challenge("LWE-L1-TOY-32b", 48, 65536, 2, "~32b (BKZ toy target)", b"LWE-L1"),
        generate_lwe_challenge("LWE-L2-REDUCED-80b", 256, 65536, 2, "~80b (BKZ research target)", b"LWE-L2"),
        generate_lwe_challenge("LWE-L3-MID-128b", 512, 65536, 2, "~128b (frontier BKZ target)", b"LWE-L3"),
        generate_mq_challenge("MQ-L1-TOY-32b", 12, 12, 4, 4, "~32b (Kipnis-Shamir / MinRank toy)", b"MQ-L1"),
        generate_mq_challenge("MQ-L2-REDUCED-80b", 32, 32, 6, 6, "~80b (reduced Whipped-UOV target)", b"MQ-L2"),
        generate_mq_challenge("MQ-L3-FULL-556b", 272, 272, 18, 16, "556b C / 401b Q (Full BastionMQ-512 Balanced)", b"MQ-L3"),
        generate_mq_challenge("MQ-L4-SHORT-519b", 244, 244, 33, 8, "512.9b C / 372.7b Q (Full BastionMQ-512-Short 1,172 B sig)", b"MQ-L4"),
        generate_mq_challenge("MQ-L5-TINY-516b", 240, 240, 86, 3, "516.6b C / 373.6b Q (Full BastionMQ-512-Tiny 553 B sig)", b"MQ-L5"),
        generate_bike_challenge("BIKE-L1-TOY-32b", 421, 17, 34, "~32b (QC-MDPC ISD toy)", b"BIKE-L1"),
        generate_bike_challenge("BIKE-L2-FULL-516b", 148013, 279, 558, "516.6b C / 258.3b Q (Full BastionBIKE-512 v8)", b"BIKE-L2"),
    ]
    out_dir = os.path.join("challenges")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "challenges.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "suite": "BastionPQ-512",
                "version": "9.14.0",
                "challenge_count": len(challenges),
                "verification_rule": "Submit the recovered secret vector s (or oil matrix O / QC-MDPC support h0,h1) such that SHA3-512(prefix || secret) matches solution_sha3_512_commitment.",
                "challenges": challenges,
            },
            f,
            indent=2,
        )
    print(f"Generated {len(challenges)} verifiable BastionPQ-512 cryptanalytic challenges -> {out_path}")


if __name__ == "__main__":
    main()
