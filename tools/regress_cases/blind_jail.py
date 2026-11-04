#!/usr/bin/env python3
"""regress case: 盲 jail（随机黑名单/禁用 builtin/执行模式）→ 反推 → 合成 → 验证"""
import os
import pathlib
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import jailmodel as JM   # noqa: E402


def main(seed: int) -> int:
    workdir = tempfile.mkdtemp()
    os.chdir(workdir)
    jail = JM.FakeJail(seed, workdir)
    res = JM.solve(JM.Sandbox(jail.run), marker="flag{", path="flag.txt", verbose=False)
    ok = bool(res["ok"])
    print(f"CASE blind_jail seed={seed} 禁字符={''.join(sorted(jail.blocked_chars)) or '-'} "
          f"禁词={sorted(jail.blocked_words) or '-'} mode={jail.mode} → "
          f"{'PASS' if ok else 'FAIL'} tries={res['tries']} payload={(res['payload'] or '')[:48]!r}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
