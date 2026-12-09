import json
import math
import sys


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    d = 3
    while d * d <= n:
        if n % d == 0:
            return False
        d += 2
    return True


def is_primitive_root_2(p: int) -> bool:
    phi = p - 1
    factors = []
    d = 2
    temp = phi
    while d * d <= temp:
        if temp % d == 0:
            factors.append(d)
            while temp % d == 0:
                temp //= d
        d += 1
    if temp > 1:
        factors.append(temp)
    return all(pow(2, phi // f, p) != 1 for f in factors)


def log2_comb(n: int, k: int) -> float:
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(2.0)


def prange_isd_bits(n: int, k: int, w: int) -> float:
    return log2_comb(n, w) - log2_comb(n - k, w)


def stern_dumer_binary_isd_bits(n: int, k: int, w: int) -> float:
    best = prange_isd_bits(n, k, w)
    for p_half in range(1, min(14, w // 2)):
        p = 2 * p_half
        for ell in range(4, min(120, n - k - (w - p))):
            prob_log2 = (
                log2_comb(k // 2, p_half)
                + log2_comb(k - k // 2, p_half)
                + log2_comb(n - k - ell, w - p)
                - log2_comb(n, w)
            )
            list_size_log2 = log2_comb(k // 2, p_half)
            cost_iter = max(list_size_log2, 2.0 * list_size_log2 - ell)
            total = cost_iter - prob_log2
            if total < best:
                best = total
    return best


def fq_gv_distance(n: int, m: int, q: int) -> int:
    target = m * math.log2(q)
    for w in range(1, n):
        vol = log2_comb(n, w) + w * math.log2(q - 1)
        if vol >= target:
            return w
    return n


def fq_peters_isd_bits(n: int, m: int, w: int, q: int) -> float:
    k = n - m
    best = log2_comb(n, w) - log2_comb(m, w)
    log2_q = math.log2(q)
    log2_qm1 = math.log2(q - 1)
    for p_half in range(1, 6):
        p = 2 * p_half
        for ell in range(1, min(20, m - (w - p))):
            prob_log2 = (
                log2_comb(k // 2, p_half)
                + log2_comb(k - k // 2, p_half)
                + log2_comb(m - ell, w - p)
                - log2_comb(n, w)
            )
            list_size_log2 = log2_comb(k // 2, p_half) + p_half * log2_qm1
            cost_iter = max(list_size_log2, 2.0 * list_size_log2 - ell * log2_q)
            total = cost_iter - prob_log2
            if total < best:
                best = total
    return best


def lwe_core_svp(n_dim: int, q: int, sigma: float):
    for beta in range(50, 4000):
        delta = (
            (beta / (2.0 * math.pi * math.e)) * ((math.pi * beta) ** (1.0 / beta))
        ) ** (1.0 / (2.0 * (beta - 1.0)))
        for m in range(n_dim, 2 * n_dim + 1, 64):
            d = n_dim + m + 1
            lhs = sigma * math.sqrt(beta)
            rhs = (delta ** (2 * beta - d - 1)) * (q ** (m / d))
            if lhs <= rhs:
                return beta, 0.292 * beta, 0.265 * beta, 0.257 * beta
    raise RuntimeError("BKZ search range exceeded")


def cbd_dist(eta: int):
    dist = {}
    denom = float(4 ** eta)
    for a in range(eta + 1):
        for b in range(eta + 1):
            p = math.comb(eta, a) * math.comb(eta, b) / denom
            dist[a - b] = dist.get(a - b, 0.0) + p
    return dist


def prod_dist(d1, d2):
    out = {}
    for x1, p1 in d1.items():
        for x2, p2 in d2.items():
            out[x1 * x2] = out.get(x1 * x2, 0.0) + p1 * p2
    return out


def exact_chernoff_mgf_log2(dist, count: int, threshold: int) -> float:
    best = 0.0
    for step in range(1, 500):
        t = step * 0.002
        mgf = sum(p * math.exp(t * x) for x, p in dist.items())
        val = (count * math.log(mgf) - t * threshold) / math.log(2.0)
        if val < best:
            best = val
    return best


def hqc_dfr_log2(p: int, w: int, wr: int, we: int, n1: int, k1: int, m_rep: int):
    lam = (2.0 * w * wr + we) / float(p)
    p_bit = 0.5 * (1.0 - math.exp(-2.0 * lam))
    d_rm = 64 * m_rep
    kld = 0.5 * math.log(0.5 / p_bit) + 0.5 * math.log(0.5 / (1.0 - p_bit))
    log2_rm_fail = math.log2(255.0) - (d_rm * kld) / math.log(2.0)
    t_rs = (n1 - k1) // 2
    log2_rs_fail = log2_comb(n1, t_rs + 1) + (t_rs + 1) * log2_rm_fail
    return p_bit, log2_rm_fail, log2_rs_fail


def fors_forgery_log2(h: int, k: int, a: int, q_sig_exp: int = 64) -> float:
    lam = 2.0 ** (q_sig_exp - h)
    prob = 0.0
    for r in range(1, 60):
        pr = math.exp(-lam) * (lam ** r) / math.factorial(r)
        pf = (1.0 - (1.0 - 2.0 ** (-a)) ** r) ** k
        prob += pr * pf
    return math.log2(prob)


def main():
    p_code = 180259
    assert is_prime(p_code), "p_code must be prime"
    assert is_primitive_root_2(p_code), "2 must be a primitive root mod p_code"

    code_prange = prange_isd_bits(2 * p_code, p_code, 2 * 263)
    code_stern = stern_dumer_binary_isd_bits(2 * p_code, p_code, 2 * 263)
    hqc256_prange = prange_isd_bits(2 * 57637, 57637, 2 * 131)
    code_pbit, code_rm_log2, code_dfr_log2 = hqc_dfr_log2(p_code, 263, 277, 277, 128, 64, 11)

    zkp_n, zkp_m, zkp_w, zkp_parties, zkp_rounds = 1088, 544, 384, 2048, 25
    zkp_gv = fq_gv_distance(zkp_n, zkp_m, 256)
    zkp_prange = prange_isd_bits(zkp_n, zkp_n - zkp_m, zkp_w)
    zkp_peters = fq_peters_isd_bits(zkp_n, zkp_m, zkp_w, 256)
    zkp_soundness = -zkp_rounds * math.log2(zkp_parties)

    plwe_beta, plwe_cl, plwe_qu, plwe_qu_opt = lwe_core_svp(2048, 65536, math.sqrt(1.5))
    mlkem1024_beta, mlkem1024_cl, mlkem1024_qu, _ = lwe_core_svp(1024, 3329, 1.0)
    mldsa87_beta, mldsa87_cl, mldsa87_qu, _ = lwe_core_svp(7 * 256, 8380417, math.sqrt(2.0))

    cbd3 = cbd_dist(3)
    pd3 = prod_dist(cbd3, cbd3)
    plwe_dfr_log2 = exact_chernoff_mgf_log2(pd3, 2 * 2048, 2047 - 128 - 3) + 1.0 + math.log2(128.0)

    slh_fors_log2 = fors_forgery_log2(72, 44, 13, 64)

    report = {
        "suite": "BastionPQ-512",
        "code_kem": {
            "p": p_code,
            "is_prime_and_primitive_root_2": True,
            "omega": 263,
            "omega_r": 277,
            "rm_repetitions": 11,
            "prange_isd_classical_bits": round(code_prange, 2),
            "stern_dumer_isd_classical_bits": round(code_stern, 2),
            "grover_isd_quantum_bits": round(code_prange / 2.0, 2),
            "bit_error_rate": round(code_pbit, 5),
            "rm_block_fail_log2": round(code_rm_log2, 2),
            "dfr_log2": round(code_dfr_log2, 2),
        },
        "plain_lwe_kem": {
            "dimension_n": 2048,
            "modulus_q": 65536,
            "m_bar": 8,
            "n_bar": 16,
            "bits_per_entry": 4,
            "sigma": round(math.sqrt(1.5), 4),
            "structured_ring": False,
            "bkz_beta": plwe_beta,
            "classical_core_svp_bits": round(plwe_cl, 2),
            "quantum_core_svp_bits": round(plwe_qu, 2),
            "quantum_core_svp_aggressive_bits": round(plwe_qu_opt, 2),
            "dfr_log2": round(plwe_dfr_log2, 2),
        },
        "zkp_sd_sig": {
            "protocol": "Hypercube-Polynomial-Identity-GGM-MPCitH",
            "field": "GF(256) embedded in GF(2^16)",
            "n": zkp_n,
            "m": zkp_m,
            "w": zkp_w,
            "parties_N": zkp_parties,
            "gilbert_varshamov_dist": zkp_gv,
            "unique_solution": zkp_w < zkp_gv,
            "prange_isd_classical_bits": round(zkp_prange, 2),
            "peters_isd_classical_bits": round(zkp_peters, 2),
            "grover_isd_quantum_bits": round(zkp_peters / 2.0, 2),
            "soundness_rounds": zkp_rounds,
            "soundness_error_log2": round(zkp_soundness, 2),
            "exact_sig_bytes": 71692,
        },
        "slh_512_sig": {
            "hash_bytes": 64,
            "hash_classical_preimage_bits": 512,
            "hash_quantum_grover_bits": 256,
            "wots_w": 32,
            "hypertree_h": 72,
            "layers_d": 12,
            "fors_k": 44,
            "fors_a": 13,
            "fors_forgery_log2_at_2p64_sigs": round(slh_fors_log2, 2),
            "exact_sig_bytes": 125504,
        },
        "nist_baselines": {
            "ml_kem_1024_classical_core_svp": round(mlkem1024_cl, 2),
            "ml_kem_1024_quantum_core_svp": round(mlkem1024_qu, 2),
            "ml_dsa_87_classical_core_svp": round(mldsa87_cl, 2),
            "ml_dsa_87_quantum_core_svp": round(mldsa87_qu, 2),
            "hqc_256_prange_isd_classical": round(hqc256_prange, 2),
            "hqc_256_grover_isd_quantum": round(hqc256_prange / 2.0, 2),
            "slh_dsa_256_grover_bits": 128.0,
        },
    }

    assert code_stern > 500.0
    assert code_prange / 2.0 > 256.0
    assert code_dfr_log2 < -256.0
    assert plwe_cl > 430.0 and plwe_qu > 390.0
    assert plwe_dfr_log2 < -256.0
    assert zkp_w < zkp_gv
    assert zkp_peters > 500.0
    assert zkp_soundness <= -270.0
    assert slh_fors_log2 < -512.0

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
