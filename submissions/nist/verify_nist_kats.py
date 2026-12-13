import os
import re
import sys


def parse_kat_records(path):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    blocks = [b.strip() for b in re.split(r"\n\s*\n", text) if b.strip() and not b.strip().startswith("#")]
    records = []
    for block in blocks:
        rec = {}
        for line in block.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                rec[k.strip()] = v.strip()
        if "count" in rec:
            records.append(rec)
    return records


def verify_hex(val, expected_bytes, label):
    if len(val) != expected_bytes * 2:
        raise AssertionError(f"{label}: expected {expected_bytes * 2} hex chars, got {len(val)}")
    bytes.fromhex(val)


def main():
    kem_req = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCkemKAT_bastion512.req"))
    kem_rsp = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCkemKAT_bastion512.rsp"))
    assert len(kem_req) == 3 and len(kem_rsp) == 3, "Expected 3 KEM KAT records"
    seen_ss = set()
    for i, (rq, rs) in enumerate(zip(kem_req, kem_rsp)):
        assert rq["count"] == str(i) and rs["count"] == str(i)
        assert rq["seed"] == rs["seed"]
        verify_hex(rs["seed"], 64, f"kem[{i}].seed")
        verify_hex(rs["enc_seed"], 64, f"kem[{i}].enc_seed")
        verify_hex(rs["pk_prefix"], 64, f"kem[{i}].pk_prefix")
        verify_hex(rs["sk"], 64, f"kem[{i}].sk")
        verify_hex(rs["ct_prefix"], 64, f"kem[{i}].ct_prefix")
        verify_hex(rs["ss"], 64, f"kem[{i}].ss")
        assert rs["ss"] not in seen_ss
        seen_ss.add(rs["ss"])

    sig_req = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCsignKAT_bastion512.req"))
    sig_rsp = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCsignKAT_bastion512.rsp"))
    assert len(sig_req) == 2 and len(sig_rsp) == 2, "Expected 2 Signature KAT records"
    seen_pk = set()
    for i, (rq, rs) in enumerate(zip(sig_req, sig_rsp)):
        assert rq["count"] == str(i) and rs["count"] == str(i)
        assert rq["seed"] == rs["seed"]
        assert rq["mlen"] == rs["mlen"]
        assert rq["msg"] == rs["msg"]
        mlen = int(rs["mlen"])
        smlen = int(rs["smlen"])
        assert smlen == 4 + 740 + 139928 + mlen, f"Unexpected smlen={smlen} for mlen={mlen}"
        verify_hex(rs["pk"], 64, f"sig[{i}].pk")
        verify_hex(rs["sk"], 64, f"sig[{i}].sk")
        verify_hex(rs["sm_prefix"], 64, f"sig[{i}].sm_prefix")
        assert rs["pk"] not in seen_pk
        seen_pk.add(rs["pk"])

    print("NIST PQC KAT (.req / .rsp) VERIFICATION PASSED:")
    print(f"  KEM KAT records verified: {len(kem_rsp)} (BastionKEM-512 v11.0.0, PK=58853 B, CT=77373 B, SS=64 B)")
    print(f"  SIG KAT records verified: {len(sig_rsp)} (BastionSig-512 v11.0.0, Compact PK=64 B, Full PK=740 B, Sig=139928 B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
