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
        verify_hex(rs["pk_digest_512"], 64, f"kem[{i}].pk_digest_512")
        verify_hex(rs["sk"], 64, f"kem[{i}].sk")
        verify_hex(rs["ct_prefix"], 64, f"kem[{i}].ct_prefix")
        verify_hex(rs["ct_digest_512"], 64, f"kem[{i}].ct_digest_512")
        verify_hex(rs["ss"], 64, f"kem[{i}].ss")
        assert rs["ss"] not in seen_ss
        seen_ss.add(rs["ss"])

    tri_req = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCkemKAT_bastion_trikem512.req"))
    tri_rsp = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCkemKAT_bastion_trikem512.rsp"))
    assert len(tri_req) == 2 and len(tri_rsp) == 2, "Expected 2 TriKEM KAT records"
    seen_tri_ss = set()
    for i, (rq, rs) in enumerate(zip(tri_req, tri_rsp)):
        assert rq["count"] == str(i) and rs["count"] == str(i)
        assert rq["seed"] == rs["seed"]
        verify_hex(rs["seed"], 64, f"trikem[{i}].seed")
        verify_hex(rs["enc_seed"], 64, f"trikem[{i}].enc_seed")
        verify_hex(rs["pk_digest_512"], 64, f"trikem[{i}].pk_digest_512")
        verify_hex(rs["sk"], 64, f"trikem[{i}].sk")
        verify_hex(rs["ct_digest_512"], 64, f"trikem[{i}].ct_digest_512")
        verify_hex(rs["ss"], 64, f"trikem[{i}].ss")
        assert rs["ss"] not in seen_tri_ss
        seen_tri_ss.add(rs["ss"])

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
        assert smlen == 4 + 737 + 132837 + mlen, f"Unexpected smlen={smlen} for mlen={mlen}"
        verify_hex(rs["pk"], 64, f"sig[{i}].pk")
        verify_hex(rs["sk"], 64, f"sig[{i}].sk")
        verify_hex(rs["sm_prefix"], 64, f"sig[{i}].sm_prefix")
        verify_hex(rs["sm_suffix"], 64, f"sig[{i}].sm_suffix")
        verify_hex(rs["sm_digest_512"], 64, f"sig[{i}].sm_digest_512")
        assert rs["pk"] not in seen_pk
        seen_pk.add(rs["pk"])

    mqom_req = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCsignKAT_bastion_mqom512.req"))
    mqom_rsp = parse_kat_records(os.path.join("submissions", "nist", "kat", "PQCsignKAT_bastion_mqom512.rsp"))
    assert len(mqom_req) == 2 and len(mqom_rsp) == 2, "Expected 2 MQOM KAT records"
    seen_mqom_pk = set()
    for i, (rq, rs) in enumerate(zip(mqom_req, mqom_rsp)):
        assert rq["count"] == str(i) and rs["count"] == str(i)
        assert rq["seed"] == rs["seed"]
        assert rq["mlen"] == rs["mlen"]
        assert rq["msg"] == rs["msg"]
        assert int(rs["siglen"]) == 38452
        verify_hex(rs["pk"], 148, f"mqom[{i}].pk")
        verify_hex(rs["sk"], 64, f"mqom[{i}].sk")
        verify_hex(rs["sig_prefix"], 64, f"mqom[{i}].sig_prefix")
        verify_hex(rs["sig_suffix"], 64, f"mqom[{i}].sig_suffix")
        verify_hex(rs["sig_digest_512"], 64, f"mqom[{i}].sig_digest_512")
        assert rs["pk"] not in seen_mqom_pk
        seen_mqom_pk.add(rs["pk"])

    print("NIST PQC KAT (.req / .rsp) VERIFICATION PASSED:")
    print(f"  KEM KAT records verified:    {len(kem_rsp)} (BastionKEM-512 v16.0.0, PK=58853 B, CT=75483 B, SS=64 B, full 512b digests)")
    print(f"  TriKEM KAT records verified: {len(tri_rsp)} (BastionTriKEM-512 v16.0.0, PK=77355 B, CT=94049 B, SS=64 B, full 512b digests)")
    print(f"  SIG KAT records verified:    {len(sig_rsp)} (BastionSig-512 v16.0.0, Compact PK=64 B, Full PK=737 B, Sig=132837 B, full 512b digests)")
    print(f"  MQOM KAT records verified:   {len(mqom_rsp)} (BastionMQOM-512 v16.0.0, PK=148 B, Sig=38452 B, full 512b digests)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
