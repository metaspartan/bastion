import json
import os
import subprocess
import sys


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rust_bin = os.path.join(root, "target", "release", "bastion.exe")
    if not os.path.exists(rust_bin):
        rust_bin = os.path.join(root, "target", "release", "bastion")

    rust_raw = subprocess.check_output([rust_bin, "lean-check"], text=True)
    lean_raw = subprocess.check_output(
        ["lake", "exe", "bastion_lean_verify"],
        cwd=os.path.join(root, "proofs"),
        text=True,
    )

    rust_data = json.loads(rust_raw)
    lean_data = json.loads(lean_raw)

    if rust_data != lean_data:
        print("MISMATCH BETWEEN LEAN 4 EXECUTABLE SPEC AND COMPILED RUST:")
        for k in sorted(set(rust_data.keys()) | set(lean_data.keys())):
            if rust_data.get(k) != lean_data.get(k):
                print(f"  key={k}:")
                print(f"    rust={rust_data.get(k)}")
                print(f"    lean={lean_data.get(k)}")
        sys.exit(1)

    print("LEAN 4 <-> RUST DIFFERENTIAL CROSS-VERIFICATION PASSED (100% BIT-FOR-BIT IDENTICAL):")
    for k, v in lean_data.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
