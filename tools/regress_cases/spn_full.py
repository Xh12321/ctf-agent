#!/usr/bin/env python3
"""regress case: 源码 → spec → 模型 → 判别器挖掘 → 末轮恢复 → 编排反演 → 自校验"""
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import spec as SP   # noqa: E402
import mine as MI   # noqa: E402

SRC = '''\
SBOX = {sbox}
PBOX = {pbox}
ROUNDS = {rounds}
WB = {wb}

def sub(state):
    return [SBOX[b] for b in state]

def permute(state):
    bits = []
    for w in state:
        bits += [(w >> (WB - 1 - i)) & 1 for i in range(WB)]
    out = [bits[p] for p in PBOX]
    res = []
    for i in range(0, len(out), WB):
        v = 0
        for b in out[i:i + WB]:
            v = (v << 1) | b
        res.append(v)
    return res

def schedule(key):
    return permute(sub(key))

def encrypt(block, key):
    state = [a ^ b for a, b in zip(block, key)]
    for r in range(ROUNDS):
        state = sub(state)
        if r < ROUNDS - 1:
            state = permute(state)
        key = schedule(key)
        state = [a ^ b for a, b in zip(state, key)]
    return state
'''


def main(seed: int) -> int:
    rng = random.Random(seed)
    wb, nw, rounds = 6, rng.choice([12, 16]), 5
    sbox = list(range(1 << wb)); rng.shuffle(sbox)
    pbox = MI.gen_pbox(wb, nw)
    src = SRC.format(sbox="[" + ",".join(map(str, sbox)) + "]",
                     pbox="[" + ",".join(map(str, pbox)) + "]",
                     rounds=rounds, wb=wb)
    spec, why = SP.extract(src)
    if spec is None:
        print(f"CASE spn_full seed={seed} FAIL 抽取:{why}"); return 1
    if not (spec.sbox == sbox and spec.pbox == pbox and spec.rounds == rounds
            and [o[0] for o in spec.schedule_ops][:2] == ["sbox", "bitperm"]):
        print(f"CASE spn_full seed={seed} FAIL 抽取参数/编排不一致"); return 1
    sched = MI.KeySchedule([("sbox",), ("bitperm", pbox)], sbox, wb, nw)
    model = MI.SPN(sbox, pbox, rounds, wb, nw, sched)
    master = [rng.randrange(1 << wb) for _ in range(nw)]
    oracle = MI.LocalOracle(model, master)
    got, rep = MI.attack(model, oracle, verbose=False)
    ok = got == master and rep.get("verdict") == "ok"
    print(f"CASE spn_full seed={seed} rounds={rounds} nw={nw} → "
          f"{'PASS' if ok else 'FAIL'} blocks={oracle.blocks} verdict={rep.get('verdict')}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
