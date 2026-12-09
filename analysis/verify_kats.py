import json
import os
import subprocess
import sys


def find_cli_binary() -> str:
    candidates = [
        os.path.join("target", "release", "bastion.exe"),
        os.path.join("target", "release", "bastion"),
        os.path.join("target", "debug", "bastion.exe"),
        os.path.join("target", "debug", "bastion"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    subprocess.run(["cargo", "build", "--release", "--workspace"], check=True)
    for c in candidates[:2]:
        if os.path.isfile(c):
            return c
    raise FileNotFoundError("Could not locate bastion CLI binary")


def main() -> int:
    with open(os.path.join("test_vectors", "bastion_kat.json"), "r", encoding="utf-8") as f:
        expected = json.load(f)

    cli = find_cli_binary()
    out = subprocess.check_output([cli, "kat-json"], text=True)
    actual = json.loads(out)

    if actual != expected:
        print("KAT VERIFICATION FAILED: mismatch against test_vectors/bastion_kat.json", file=sys.stderr)
        return 1

    print("KAT VERIFICATION PASSED: exact byte-for-byte match across Hash, KEM, Sig, and AEAD")
    return 0


if __name__ == "__main__":
    sys.exit(main())
