#!/usr/bin/env python3
"""regress case: 数据假设审计 + 受约束重采样"""
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import dataaudit as DA   # noqa: E402


def main(seed: int) -> int:
    rng = random.Random(seed)
    junk = bytes(rng.randrange(1, 256) for _ in range(16))
    a = DA.audit_cstring(b"/bin/sh" + junk, 0, expect=b"/bin/sh")
    ok = a["risk"] == "HIGH" and not a["terminated"]
    def gen(r, _n=rng.choice([8, 12])):
        return bytes(r.randrange(256) for _ in range(_n))
    p, tries = DA.satisfy(gen, [DA.printable, DA.no_byte(0x0A), DA.no_byte(0x00)], seed=seed)
    ok = ok and all(32 <= x <= 126 for x in p) and b"\n" not in p and b"\0" not in p
    print(f"CASE payload_constraints seed={seed} → {'PASS' if ok else 'FAIL'} "
          f"串审计={a['risk']} 重采样={tries}次")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
