#!/usr/bin/env python3
"""regress case: 编码未知的状态机 → 反推映射 → 搜索到达目标"""
import pathlib
import random
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import search as SE   # noqa: E402


def main(seed: int) -> int:
    rng = random.Random(seed)
    size = rng.choice([7, 8, 9])
    goal = (size - 1, size - 1)
    walls = set()
    while len(walls) < 5 or not SE._connected(size, walls, (0, 0), goal):
        walls = {(rng.randrange(size), rng.randrange(size)) for _ in range(rng.choice([8, 12]))}
        walls -= {(0, 0), goal}
    symbols = list("abcdefg")[:4]
    env = SE.GridWorld(size, list(walls), (0, 0), goal, symbols, rng)
    res = SE.solve(env, symbols, max_steps=1500)
    ok = res["done"]
    print(f"CASE grid_encoding seed={seed} size={size} walls={len(walls)} → "
          f"{'PASS' if ok else 'FAIL'} steps={res['steps']}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 0))
