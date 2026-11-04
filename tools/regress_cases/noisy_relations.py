#!/usr/bin/env python3
"""regress case: 带噪同余关系 → 后端决策 → 求解 → 残差复核"""
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import relations as RE   # noqa: E402


def main(seed: int) -> int:
    rng = random.Random(seed)
    bits = rng.choice([40, 48, 56])
    bbits = rng.choice([6, 8])
    k = max(6, bits // bbits + rng.choice([0, 2]))
    n, s, rels = RE._mk_instance(bits, bbits, k, seed)
    res = RE.solve(n, rels, bound_bits=bbits, verbose=False)
    ok = res["residual_ok"] and res["s"] == s
    print(f"CASE noisy_relations seed={seed} bits={bits} noise={bbits} k={k} → "
          f"{'PASS' if ok else 'FAIL'} backend={res['backend']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
