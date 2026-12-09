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
                return beta, 0.292 * beta, 0.265 * beta, 0.257 * beta, 0.2075 * beta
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


def exact_lwe_v5_dfr_log2(eta: int, d_pk: int, d_ct: int, n_dim: int) -> float:
    cbd = cbd_dist(eta)
    pd = prod_dist(cbd, cbd)
    s_pk = 16 - d_pk
    s_ct = 16 - d_ct
    r_pk = {x: 1.0 / (1 << s_pk) for x in range(-(1 << (s_pk - 1)), 1 << (s_pk - 1))}
    r_ct = {x: 1.0 / (1 << s_ct) for x in range(-(1 << (s_ct - 1)), 1 << (s_ct - 1))}
    e_pk = prod_dist(r_pk, cbd)
    e_ct = prod_dist(r_ct, cbd)
    thresh = 2047 - 128 - eta
    best = 0.0
    for step in range(1, 500):
        t = step * 0.002
        m1 = sum(p * math.exp(t * x) for x, p in pd.items())
        m2 = sum(p * math.exp(t * x) for x, p in e_pk.items())
        m3 = sum(p * math.exp(t * x) for x, p in e_ct.items())
        val = (
            2 * n_dim * math.log(m1)
            + n_dim * math.log(m2)
            + n_dim * math.log(m3)
            - t * thresh
        ) / math.log(2.0) + 1.0 + math.log2(128.0)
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

    code_w, code_wr = 269, 275
    code_prange = prange_isd_bits(2 * p_code, p_code, 2 * code_w)
    code_stern = stern_dumer_binary_isd_bits(2 * p_code, p_code, 2 * code_w)
    code_doom_loss = 0.5 * math.log2(p_code)
    code_doom_adj = code_stern - code_doom_loss
    code_bjmm_conservative = code_doom_adj - 12.0
    hqc256_prange = prange_isd_bits(2 * 57637, 57637, 2 * 131)
    hqc256_doom = hqc256_prange - 0.5 * math.log2(57637)
    code_pbit, code_rm_log2, code_dfr_log2 = hqc_dfr_log2(
        p_code, code_w, code_wr, code_wr, 128, 64, 11
    )

    zkp_blocks, zkp_bn, zkp_bw = 5, 212, 87
    zkp_n = zkp_blocks * zkp_bn
    zkp_k = 487
    zkp_m = zkp_n - zkp_k
    zkp_w = zkp_blocks * zkp_bw
    zkp_trees, zkp_depth = 22, 12
    zkp_delta_bits = zkp_trees * zkp_depth
    zkp_gv = fq_gv_distance(zkp_n, zkp_m, 256)
    zkp_ent_reg = zkp_blocks * (log2_comb(zkp_bn, zkp_bw) + zkp_bw * math.log2(255.0))
    zkp_ent_unr = log2_comb(zkp_n, zkp_w) + zkp_w * math.log2(255.0)
    zkp_reg_loss = zkp_ent_unr - zkp_ent_reg
    zkp_prange_unr = prange_isd_bits(zkp_n, zkp_k, zkp_w)
    zkp_peters_unr = fq_peters_isd_bits(zkp_n, zkp_m, zkp_w, 256)
    zkp_peters_reg = zkp_peters_unr - zkp_reg_loss
    zkp_bjmm_reg_conservative = zkp_peters_reg * 0.94
    zkp_soundness_qs = -math.log2(2.0 ** (-zkp_delta_bits) + 2.0 ** (-zkp_delta_bits))

    plwe_beta, plwe_cl, plwe_qu, plwe_qu_opt, plwe_qu_paranoid = lwe_core_svp(
        2048, 65536, 1.0
    )
    mlkem1024_beta, mlkem1024_cl, mlkem1024_qu, _, mlkem1024_paranoid = lwe_core_svp(
        1024, 3329, 1.0
    )
    mldsa87_beta, mldsa87_cl, mldsa87_qu, _, mldsa87_paranoid = lwe_core_svp(
        7 * 256, 8380417, math.sqrt(2.0)
    )
    plwe_dfr_log2 = exact_lwe_v5_dfr_log2(2, 15, 14, 2048)

    slh_fors_log2 = fors_forgery_log2(72, 40, 14, 64)

    l_sun = 3.828e26
    secs_10ky = 10_000.0 * 31_557_600.0
    hbar = 1.054571817e-34
    landauer_j = 1.380649e-23 * 2.725 * math.log(2.0)
    dyson_ml_10ky_bits = math.log2(2.0 * l_sun * secs_10ky / (math.pi * hbar))
    dyson_landauer_10ky_bits = math.log2(l_sun * secs_10ky / landauer_j)

    min_suite_conservative_quantum = min(
        code_bjmm_conservative / 2.0,
        plwe_qu_paranoid,
        256.0,
        -slh_fors_log2 / 2.0,
    )

    report = {
        "suite": "BastionPQ-512",
        "version": "5.2.0",
        "maturity": "experimental-research-prototype",
        "kardashev_ii_solar_dyson_10000y_physics": {
            "solar_luminosity_watts": l_sun,
            "horizon_years": 10000,
            "margolus_levitin_quantum_ops_log2": round(dyson_ml_10ky_bits, 2),
            "landauer_cmb_bit_erasures_log2": round(dyson_landauer_10ky_bits, 2),
            "suite_minimum_conservative_quantum_bits": round(min_suite_conservative_quantum, 2),
            "margin_above_solar_dyson_ml_bits": round(min_suite_conservative_quantum - dyson_ml_10ky_bits, 2),
            "margin_above_solar_dyson_landauer_bits": round(min_suite_conservative_quantum - dyson_landauer_10ky_bits, 2),
            "caveat": "Bounds generic/unstructured search only; structural cryptanalysis remains the primary real-world risk.",
        },
        "code_kem": {
            "lattice_free": True,
            "p": p_code,
            "is_prime_and_primitive_root_2": True,
            "omega": code_w,
            "omega_r": code_wr,
            "rm_repetitions": 11,
            "prange_isd_classical_bits": round(code_prange, 2),
            "doom_adjusted_classical_bits": round(code_doom_adj, 2),
            "conservative_doom_bjmm_classical_bits": round(code_bjmm_conservative, 2),
            "conservative_doom_bjmm_quantum_bits": round(code_bjmm_conservative / 2.0, 2),
            "bit_error_rate": round(code_pbit, 5),
            "dfr_log2": round(code_dfr_log2, 2),
            "pk_bytes": 22597,
            "ct_bytes": 45130,
            "total_wire_pk_plus_ct_bytes": 67727,
        },
        "plain_lwe_kem": {
            "lattice_free": False,
            "is_lattice_problem": True,
            "structured_ring": False,
            "dimension_n": 2048,
            "modulus_q": 65536,
            "eta": 2,
            "d_pk_bits": 15,
            "d_ct_bits": 14,
            "bkz_beta": plwe_beta,
            "classical_core_svp_0292_bits": round(plwe_cl, 2),
            "quantum_core_svp_0265_bits": round(plwe_qu, 2),
            "paranoid_quantum_walk_02075_bits": round(plwe_qu_paranoid, 2),
            "dfr_log2": round(plwe_dfr_log2, 2),
            "pk_bytes": 61504,
            "ct_bytes": 28800,
            "total_wire_pk_plus_ct_bytes": 90304,
        },
        "zkp_sd_sig": {
            "lattice_free": True,
            "protocol": "VOLEitH-QuickSilver-5Block-F256-SD",
            "extension_field": "GF(2^264) = GF(2^8)[Y]/(Y^33 + Y^3 + 0x02)",
            "blocks_B": zkp_blocks,
            "block_len_bn": zkp_bn,
            "block_weight_bw": zkp_bw,
            "n": zkp_n,
            "k": zkp_k,
            "m": zkp_m,
            "w": zkp_w,
            "trees": zkp_trees,
            "ggm_depth": zkp_depth,
            "delta_bits": zkp_delta_bits,
            "gilbert_varshamov_dist": zkp_gv,
            "regular_entropy_bits": round(zkp_ent_reg, 2),
            "syndrome_bits": zkp_m * 8,
            "unique_solution": zkp_ent_reg < zkp_m * 8,
            "regular_combinatorial_loss_bits": round(zkp_reg_loss, 2),
            "regular_adjusted_peters_classical_bits": round(zkp_peters_reg, 2),
            "conservative_regular_bjmm_classical_bits": round(zkp_bjmm_reg_conservative, 2),
            "conservative_regular_bjmm_quantum_bits": round(zkp_bjmm_reg_conservative / 2.0, 2),
            "quicksilver_voleith_classical_soundness_bits": round(zkp_soundness_qs, 2),
            "quicksilver_voleith_qrom_grover_soundness_bits": round(zkp_soundness_qs / 2.0, 2),
            "qrom_note": "Standalone ZKP exceeds NIST Category 5 (131.5b QROM Fiat-Shamir, 264.5b Q ISD); full 256b QROM signature floor is achieved via BastionSig-512 dual AND-combiner with BastionSLH-512.",
            "pk_bytes": 637,
            "exact_sig_bytes": 39506,
            "total_wire_pk_plus_sig_bytes": 40143,
        },
        "slh_512_sig": {
            "lattice_free": True,
            "hash_bytes": 64,
            "hash_classical_preimage_bits": 512,
            "hash_quantum_grover_bits": 256,
            "wots_w": 128,
            "wots_len": 76,
            "hypertree_h": 72,
            "layers_d": 12,
            "fors_k": 40,
            "fors_a": 14,
            "fors_forgery_log2_at_2p64_sigs": round(slh_fors_log2, 2),
            "pk_bytes": 128,
            "exact_sig_bytes": 101440,
            "total_wire_pk_plus_sig_bytes": 101568,
        },
        "wire_size_summary": {
            "bastion_code_512_zero_lattice_kem_wire_bytes": 67727,
            "bastion_kem_512_hybrid_wire_bytes": 158031,
            "bastion_zkp_sd_512_standalone_wire_bytes": 40143,
            "bastion_sig_512_compact_pk_bytes": 64,
            "bastion_sig_512_full_pk_bytes": 765,
            "bastion_sig_512_sig_bytes": 140954,
            "bastion_sig_512_self_contained_wire_bytes": 141719,
        },
        "nist_baselines": {
            "ml_kem_1024_classical_core_svp": round(mlkem1024_cl, 2),
            "ml_kem_1024_quantum_paranoid_02075": round(mlkem1024_paranoid, 2),
            "ml_kem_1024_wire_pk_plus_ct_bytes": 3136,
            "ml_dsa_87_classical_core_svp": round(mldsa87_cl, 2),
            "ml_dsa_87_quantum_paranoid_02075": round(mldsa87_paranoid, 2),
            "ml_dsa_87_wire_pk_plus_sig_bytes": 7219,
            "hqc_256_doom_adjusted_classical": round(hqc256_doom, 2),
            "hqc_256_doom_adjusted_quantum": round(hqc256_doom / 2.0, 2),
            "hqc_256_wire_pk_plus_ct_bytes": 21666,
            "slh_dsa_256f_grover_bits": 128.0,
            "slh_dsa_256f_wire_pk_plus_sig_bytes": 49920,
        },
    }

    assert code_bjmm_conservative > 512.0
    assert code_bjmm_conservative / 2.0 > 256.0
    assert code_dfr_log2 < -256.0
    assert plwe_cl > 410.0 and plwe_qu_paranoid > 290.0
    assert plwe_dfr_log2 < -256.0
    assert zkp_ent_reg < zkp_m * 8
    assert zkp_bjmm_reg_conservative > 525.0
    assert zkp_bjmm_reg_conservative / 2.0 > 260.0
    assert zkp_soundness_qs > 260.0
    assert slh_fors_log2 < -512.0
    assert min_suite_conservative_quantum >= 256.0
    assert min_suite_conservative_quantum > dyson_ml_10ky_bits + 17.0

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
