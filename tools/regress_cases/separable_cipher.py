#!/usr/bin/env python3
"""regress case: 可分离黑盒加密 → 加法装配求值（目标输入从不被查询）"""
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import decomp as DC   # noqa: E402


def main(seed: int) -> int:
    rng = random.Random(seed)
    n, wb = 8, 8
    F = []
    for _ in range(n):
        t = list(range(256)); rng.shuffle(t); F.append(t)
    M = DC._rand_invertible(n * wb, rng)

    def true_enc(b):
        x = int.from_bytes(b, "big"); y = 0
        for i in range(n):
            y = (y << wb) | F[i][(x >> (wb * (n - 1 - i))) & 0xFF]
        return DC._apply(M, y).to_bytes(n, "big")

    def enc(words):
        bb = bytes(words)
        assert b"flag" not in bb, "oracle 拒绝含目标模式的输入"
        return list(true_enc(bb))

    secret = b"flag" + bytes(rng.randrange(256) for _ in range(n - 4))
    model = DC.probe_additive(enc, n=n, wb=wb, verbose=False)
    ok = model is not None and model.to_bytes(list(secret)) == true_enc(secret)
    print(f"CASE separable_cipher seed={seed} → {'PASS' if ok else 'FAIL'}"
          f"（目标含 flag 且从未查询）")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
