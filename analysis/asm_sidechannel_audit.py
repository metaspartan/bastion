import glob
import json
import os
import re
import subprocess
import sys


SECRET_NO_DIV_PATTERNS = [
    "bastion_pq2ct",
    "code_kem",
    "mdpc_kem",
    "plain_lwe_kem",
    "prime_kem",
    "pke_decrypt",
    "decaps",
    "mq_sig",
    "mqom_sig",
    "zkp_sd_sig",
    "aead",
    "threshold",
    "keccak",
    "blake3",
    "bastion_pq4hash",
    "slh_sig",
    "hybrid_sig",
    "hybrid_kem",
    "dual_mq_sig",
    "dual_code_kem",
    "tri_kem",
    "armor",
    "ratchet",
    "kdf",
    "rng",
    "cert",
    "easy",
]

SECRET_NO_VARSHIFT_FUNCTIONS = [
    "sparse_to_words",
    "positions_to_poly",
    "sample_error_pair",
    "gf256_inv_ct",
    "gf256_mul_ct_for_audit",
    "gf16_inv_ct",
    "gf16_mul_ct_for_audit",
    "f264_mul",
    "f496_mul",
    "f512_mul",
    "f520_mul",
    "rs_decode_block_ct",
    "solve_linear_gf16_ct",
    "ct_eq",
    "ct_select",
    "ct_bit_u64",
    "bgf_threshold",
    "leech24_encode_ct",
    "leech24_decode_ct",
    "decode_half_leech_ct",
    "compress_ct_9410",
    "decompress_ct_9410",
    "f4_mul_ct_for_audit",
    "f4_to_f256_ct",
    "f16_to_f256_ct",
    "fq_inv_ct",
    "fq_mod_ct_for_audit",
    "gf16_to_gf256_ct_for_audit",
    "ct_b64_encode_6bit_for_audit",
    "ct_b64_decode_char_for_audit",
    "ct_mod_u32_for_audit",
    "ct_eq_mask_u16_for_audit",
    "ct_lt_mask_u64_for_audit",
    "ct_abs_i32_for_audit",
    "bgf_threshold_for_audit",
    "ct_ge_u16_for_audit",
    "fq_round3_idx_ct_for_audit",
    "f3_from_centered_i32_ct_for_audit",
    "bdoz_mac_verify_for_audit",
    "gf256_to_gf16_mask_for_audit",
    "check_f3_elem_ct_for_audit",
    "ct_all_lt_usize_step_for_audit",
]

ZERO_BRANCH_FUNCTIONS = [
    "gf256_inv_ct",
    "gf16_inv_ct",
    "gf256_mul_ct_for_audit",
    "gf16_mul_ct_for_audit",
    "f4_mul_ct_for_audit",
    "f4_to_f256_ct",
    "f16_to_f256_ct",
    "compress_ct_9410",
    "decompress_ct_9410",
    "ct_bit_u64",
    "leech24_decode_ct",
    "fq_inv_ct",
    "fq_mod_ct_for_audit",
    "gf16_to_gf256_ct_for_audit",
    "ct_b64_encode_6bit_for_audit",
    "ct_b64_decode_char_for_audit",
    "ct_mod_u32_for_audit",
    "ct_eq_mask_u16_for_audit",
    "ct_lt_mask_u64_for_audit",
    "ct_abs_i32_for_audit",
    "bgf_threshold_for_audit",
    "ct_ge_u16_for_audit",
    "fq_round3_idx_ct_for_audit",
    "f3_from_centered_i32_ct_for_audit",
    "bdoz_mac_verify_for_audit",
    "gf256_to_gf16_mask_for_audit",
    "check_f3_elem_ct_for_audit",
    "ct_all_lt_usize_step_for_audit",
]

ZERO_LUT_FUNCTIONS = [
    "gf256_inv_ct",
    "gf16_inv_ct",
    "gf256_mul_ct_for_audit",
    "gf16_mul_ct_for_audit",
    "f4_mul_ct_for_audit",
    "f4_to_f256_ct",
    "f16_to_f256_ct",
    "compress_ct_9410",
    "decompress_ct_9410",
    "ct_bit_u64",
    "fq_inv_ct",
    "fq_mod_ct_for_audit",
    "gf16_to_gf256_ct_for_audit",
    "ct_b64_encode_6bit_for_audit",
    "ct_b64_decode_char_for_audit",
    "ct_mod_u32_for_audit",
    "ct_eq_mask_u16_for_audit",
    "ct_lt_mask_u64_for_audit",
    "ct_abs_i32_for_audit",
    "bgf_threshold_for_audit",
    "ct_ge_u16_for_audit",
    "fq_round3_idx_ct_for_audit",
    "f3_from_centered_i32_ct_for_audit",
    "bdoz_mac_verify_for_audit",
    "gf256_to_gf16_mask_for_audit",
    "check_f3_elem_ct_for_audit",
    "ct_all_lt_usize_step_for_audit",
]

ZEROIZE_FUNCTIONS = [
    "zeroize_bytes",
    "zeroize_u16",
    "zeroize_u32",
    "zeroize_i32",
    "zeroize_u64",
    "zeroize_usize",
]

ALLOWED_PUBLIC_DIV_SUBSTRINGS = [
    "available_parallelism",
    "chunks_mut",
    "derive_password_key",
    "format",
    "display",
    "debug",
    "hash_map",
    "raw_table",
    "alloc",
    "panicking",
]

DIV_RE = re.compile(r"^\s*(?:i?div[bwlq]?)\b")
VARSHIFT_RE = re.compile(r"^\s*(?:shl|shr|sal|sar|rol|ror|shld|shrd)[bwlq]?\s+%cl,")
JCC_RE = re.compile(
    r"^\s*j(?:e|ne|z|nz|g|ge|l|le|a|ae|b|be|s|ns|o|no|p|np|pe|po|cxz|ecxz|rcxz)\b"
)
FUNC_START_RE = re.compile(r"^(_R[A-Za-z0-9_.$]+|_ZN[A-Za-z0-9_.$]+):$")
FUNC_END_RE = re.compile(r"^\s*\.(?:seh_endproc|cfi_endproc|size|section|text)\b")
MEM_STORE_RE = re.compile(r"^\s*(?:mov[bwlq]|movups|movaps|movdqu|movdqa|vmovdqu|vmovups|stos[bwlq])\b.*\(.*\)")
LUT_LOAD_RE = re.compile(r"^\s*(?:mov(?:z|s)?[bwlq]?|v?mov[a-z]*)\s+[^,]*(?:\(%rip\)|\(%r[a-z0-9]+,%r[a-z0-9]+)")
BARRIER_RE = re.compile(r"#MEMBARRIER|\bmfence\b|\block\b")


def emit_release_asm(repo_root):
    cmd = [
        "cargo",
        "rustc",
        "--release",
        "-p",
        "bastion-pq",
        "--lib",
        "--",
        "--emit=asm",
    ]
    res = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
    if res.returncode != 0:
        sys.stderr.write(res.stdout)
        sys.stderr.write(res.stderr)
        raise RuntimeError(f"cargo rustc --emit=asm failed with exit code {res.returncode}")

    candidates = []
    for pattern in [
        os.path.join(repo_root, "target", "release", "deps", "bastion_pq-*.s"),
        os.path.join(repo_root, "target", "release", "build", "bastion-pq", "*", "out", "bastion_pq-*.s"),
    ]:
        candidates.extend(glob.glob(pattern))
    if not candidates:
        raise FileNotFoundError("No emitted bastion_pq-*.s assembly file found under target/release")
    candidates.sort(key=lambda p: (os.path.getmtime(p), os.path.getsize(p)), reverse=True)
    return candidates[0]


def parse_functions(asm_path):
    funcs = {}
    cur_name = None
    cur_lines = []
    with open(asm_path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            m = FUNC_START_RE.match(line)
            if m:
                if cur_name is not None:
                    funcs[cur_name] = cur_lines
                cur_name = m.group(1)
                cur_lines = []
                continue
            if cur_name is not None:
                if FUNC_END_RE.match(line):
                    funcs[cur_name] = cur_lines
                    cur_name = None
                    cur_lines = []
                else:
                    cur_lines.append(line)
    if cur_name is not None:
        funcs[cur_name] = cur_lines
    return funcs


def is_bastion_symbol(sym):
    return "bastion_pq" in sym


def audit_functions(funcs):
    bastion_funcs = {k: v for k, v in funcs.items() if is_bastion_symbol(k)}
    div_violations = []
    varshift_violations = []
    branch_violations = []
    lut_violations = []
    zeroize_checks = {}
    audited_secret_funcs = 0
    matched_varshift_targets = set()
    matched_branch_targets = set()
    matched_lut_targets = set()

    for sym, lines in bastion_funcs.items():
        div_insns = [ln.strip() for ln in lines if DIV_RE.match(ln)]
        varshift_insns = [ln.strip() for ln in lines if VARSHIFT_RE.match(ln)]
        jcc_insns = [ln.strip() for ln in lines if JCC_RE.match(ln)]
        lut_insns = [
            ln.strip()
            for ln in lines
            if LUT_LOAD_RE.match(ln) and "@GOTPCREL" not in ln
        ]

        if any(pat in sym for pat in SECRET_NO_DIV_PATTERNS):
            audited_secret_funcs += 1
            if div_insns and not any(allow in sym for allow in ALLOWED_PUBLIC_DIV_SUBSTRINGS):
                div_violations.append({"symbol": sym, "instructions": div_insns})

        for target in SECRET_NO_VARSHIFT_FUNCTIONS:
            if target in sym:
                matched_varshift_targets.add(target)
                if varshift_insns:
                    varshift_violations.append(
                        {"target": target, "symbol": sym, "instructions": varshift_insns}
                    )

        for target in ZERO_BRANCH_FUNCTIONS:
            if target in sym:
                matched_branch_targets.add(target)
                if jcc_insns:
                    branch_violations.append(
                        {"target": target, "symbol": sym, "instructions": jcc_insns}
                    )

        for target in ZERO_LUT_FUNCTIONS:
            if target in sym:
                matched_lut_targets.add(target)
                if lut_insns:
                    lut_violations.append(
                        {"target": target, "symbol": sym, "instructions": lut_insns}
                    )

        for zname in ZEROIZE_FUNCTIONS:
            if sym.endswith(zname) or f"{len(zname)}{zname}" in sym:
                has_store = any(MEM_STORE_RE.match(ln) for ln in lines)
                has_barrier = any(BARRIER_RE.search(ln) for ln in lines)
                zeroize_checks[zname] = {
                    "symbol": sym,
                    "has_volatile_store": has_store,
                    "has_membarrier": has_barrier,
                    "insn_lines": len(lines),
                }

    missing_zeroize = [z for z in ZEROIZE_FUNCTIONS if z not in zeroize_checks]
    missing_varshift_targets = [
        t for t in SECRET_NO_VARSHIFT_FUNCTIONS if t not in matched_varshift_targets
    ]
    missing_branch_targets = [t for t in ZERO_BRANCH_FUNCTIONS if t not in matched_branch_targets]
    missing_lut_targets = [t for t in ZERO_LUT_FUNCTIONS if t not in matched_lut_targets]
    zeroize_failures = [
        z
        for z, info in zeroize_checks.items()
        if not (info["has_volatile_store"] and info["has_membarrier"])
    ]

    passed = (
        len(bastion_funcs) > 100
        and len(div_violations) == 0
        and len(varshift_violations) == 0
        and len(branch_violations) == 0
        and len(lut_violations) == 0
        and len(missing_varshift_targets) == 0
        and len(missing_branch_targets) == 0
        and len(missing_lut_targets) == 0
        and len(missing_zeroize) == 0
        and len(zeroize_failures) == 0
        and "f512_mul" in matched_varshift_targets
    )

    return {
        "passed": passed,
        "total_symbols_parsed": len(funcs),
        "bastion_symbols_parsed": len(bastion_funcs),
        "audited_secret_functions": audited_secret_funcs,
        "matched_varshift_targets": sorted(matched_varshift_targets),
        "missing_varshift_targets": missing_varshift_targets,
        "matched_branch_targets": sorted(matched_branch_targets),
        "missing_branch_targets": missing_branch_targets,
        "matched_lut_targets": sorted(matched_lut_targets),
        "missing_lut_targets": missing_lut_targets,
        "div_violations": div_violations,
        "varshift_violations": varshift_violations,
        "branch_violations": branch_violations,
        "lut_violations": lut_violations,
        "zeroize_checks": zeroize_checks,
        "missing_zeroize": missing_zeroize,
        "zeroize_failures": zeroize_failures,
    }


def main():
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    asm_path = emit_release_asm(repo_root)
    funcs = parse_functions(asm_path)
    report = audit_functions(funcs)
    report["asm_file"] = os.path.relpath(asm_path, repo_root).replace("\\", "/")
    print(json.dumps(report, indent=2))
    if not report["passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
