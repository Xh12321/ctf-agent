#!/usr/bin/env python3
"""regress case: 随机校验器二进制 → 反汇编摘要 → 黑盒建模 → 恢复输入 → 对拍"""
import pathlib
import random
import re
import string
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import disasm as DS   # noqa: E402
import binmodel as BM  # noqa: E402

TPL = r'''
#include <stdio.h>
#include <unistd.h>
static const char S[] = "{secret}";
int main(void){{ char b[128]={{0}};
  int n = read(0,b,127); if(n<0) return 1;
  int c=0; {scoring}
  printf("score %d\n", c); return 0; }}
'''


def main(seed: int) -> int:
    rng = random.Random(seed)
    n = rng.choice([8, 10, 12])
    alphabet = string.ascii_lowercase + "{}_"
    secret = "".join(rng.choice(alphabet) for _ in range(n))
    scoring = ("for(int i=0;i<%d;i++) if(b[i]==S[i]) c++;" % n if rng.random() < 0.5
               else "while(c<%d && b[c]==S[c]) c++;" % n)
    d = tempfile.mkdtemp()
    cf, bf = d + "/c.c", d + "/c"
    open(cf, "w").write(TPL.format(secret=secret, scoring=scoring))
    r = subprocess.run(["gcc", "-O1", "-o", bf, cf], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"CASE checker_binary seed={seed} FAIL gcc:{r.stderr[:60]}"); return 1
    funcs, engine = DS.summarize(bf)
    h = BM.Harness([bf])
    pat = re.compile(rb"score (\d+)")
    h.score = lambda res: float(pat.search(res["out"]).group(1)) if pat.search(res["out"]) else 0.0
    out = BM.solve(h, length=n, verbose=False)
    ok = out["input"] == secret.encode() and out["score"] >= n
    print(f"CASE checker_binary seed={seed} len={n} 摘要引擎={engine} "
          f"恢复={'PASS' if ok else 'FAIL'} runs={h.runs} 策略={out['strategy']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
