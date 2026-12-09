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


def main():
    challenges = [
        generate_sd_challenge("SD-L1-TOY-32b", 2, 16, 4, 14, "~32b (solvable on laptop)", b"SD-L1"),
        generate_sd_challenge("SD-L2-REDUCED-64b", 3, 28, 8, 38, "~64b (GPU/cluster target)", b"SD-L2"),
        generate_sd_challenge("SD-L3-MID-128b", 4, 52, 18, 96, "~128b (frontier research)", b"SD-L3"),
        generate_sd_challenge("SD-L4-FULL-529b", 5, 212, 87, 487, "529b C / 264.5b Q (Full BastionZKP-SD-512 v6)", b"SD-L4"),
        generate_lwe_challenge("LWE-L1-TOY-32b", 48, 65536, 2, "~32b (BKZ toy target)", b"LWE-L1"),
        generate_lwe_challenge("LWE-L2-REDUCED-80b", 256, 65536, 2, "~80b (BKZ research target)", b"LWE-L2"),
        generate_lwe_challenge("LWE-L3-MID-128b", 512, 65536, 2, "~128b (frontier BKZ target)", b"LWE-L3"),
    ]
    out_dir = os.path.join("challenges")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "challenges.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "suite": "BastionPQ-512",
                "version": "6.1.0",
                "challenge_count": len(challenges),
                "verification_rule": "Submit the recovered secret vector s such that SHA3-512(prefix || s) matches solution_sha3_512_commitment and H*s = syndrome (or ||b - A*s||_inf <= 2).",
                "challenges": challenges,
            },
            f,
            indent=2,
        )
    print(f"Generated {len(challenges)} verifiable BastionPQ-512 cryptanalytic challenges -> {out_path}")


if __name__ == "__main__":
    main()
