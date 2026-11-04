#!/usr/bin/env python3
"""search.py —— 模型→搜索编译 + 编码反推（C7）

动机（复盘）：一道游戏题逻辑已白盒化，但"符号 → 动作"的编码靠人猜，猜错方向就白跑。
本工具把它变成两件可执行的事：
  1) **编码反推**：符号 s 的效果 = 观测位移 Δ(s)，用探测把 Δ 学出来（不必知道符号语义）
  2) **模型→搜索**：在已学的可通行图上做 BFS；遇到墙（执行后位置不变）就把该边标死、
     重规划。全程不依赖"整条路径一次成功"。

接口（真实场景把它接到 socket/gdb 封装上即可）:
    env.observe() -> 可哈希状态（坐标元组）
    env.act(symbol) -> None（执行；无返回值，靠 observe 看效果）
    env.done() -> bool
用法:
    res = solve(env, symbols=list("udlr") + ["x"], max_steps=600)
    res["mapping"], res["steps"], res["path"]
"""
from __future__ import annotations

import argparse
import random
import sys
from collections import deque


# ------------------------------------------------------------------ 求解器
def solve(env, symbols, max_steps=800, verbose=False):
    """① 编码反推：符号 → 位移 Δ；② 前沿探索：每轮必新增"新格"或"新墙"，必然终止"""
    mapping, walls, path = {}, set(), []
    visited = {env.observe()}
    steps = 0

    def step(s):
        nonlocal steps
        before = env.observe()
        env.act(s)
        steps += 1
        return env.observe(), env.observe() != before

    # ---- ① 编码反推（语义未知的符号，靠观测位移学）
    unknown = list(symbols)
    guard = 0
    while unknown and guard < 30 and steps < max_steps:
        guard += 1
        for s in list(unknown):
            if steps >= max_steps:
                break
            before = env.observe()
            after, moved = step(s)
            if moved:
                mapping[s] = (after[0] - before[0], after[1] - before[1])
                unknown.remove(s)
                visited.add(after)
        if unknown and mapping:                  # 换个格子再试被墙挡掉的符号
            for s in mapping:
                before = env.observe()
                after, moved = step(s)
                if moved:
                    visited.add(after)
                    break
    if verbose:
        print(f"  [learn] 映射={mapping} 未定={unknown} (steps={steps})")

    # ---- ② 前沿探索
    while steps < max_steps and not env.done() and mapping:
        cur = env.observe()
        frontier = []
        for cell in visited:
            for s, d in mapping.items():
                nb = (cell[0] + d[0], cell[1] + d[1])
                if nb in visited or nb in walls:
                    continue
                frontier.append((cell, s, nb))
        if not frontier:
            break
        dist = _bfs_visited(cur, [f[0] for f in frontier], visited, mapping, walls)
        frontier = [f for f in frontier if f[0] in dist]
        if not frontier:
            break
        entry, sym, target = min(frontier, key=lambda f: dist[f[0]] + 1)
        route = _path_in_visited(cur, entry, visited, mapping, walls)
        if route is None:
            walls.add(target)
            continue
        failed = False
        for s2 in route:
            _, moved = step(s2)
            path.append(s2)
            if not moved:
                failed = True
                break
        if failed:
            continue
        after, moved = step(sym)
        path.append(sym)
        if moved:
            visited.add(after)
        else:
            walls.add(target)
    return {"done": env.done(), "steps": steps, "mapping": mapping,
            "path": path, "visited": len(visited)}


def _bfs_visited(src, targets, visited, mapping, walls):
    """在已知可通行格上做 BFS，返回到每个目标的距离"""
    q = deque([(src, 0)])
    seen = {src}
    dist = {}
    tset = set(targets)
    while q:
        pos, d0 = q.popleft()
        if pos in tset:
            dist[pos] = d0
        for d in mapping.values():
            nb = tuple(x + dx for x, dx in zip(pos, d))
            if nb in seen or nb not in visited or nb in walls:
                continue
            seen.add(nb)
            q.append((nb, d0 + 1))
    return dist


def _path_in_visited(src, dst, visited, mapping, walls):
    q = deque([(src, [])])
    seen = {src}
    while q:
        pos, p = q.popleft()
        if pos == dst:
            return p
        for s, d in mapping.items():
            nb = tuple(x + dx for x, dx in zip(pos, d))
            if nb in seen or nb not in visited or nb in walls:
                continue
            seen.add(nb)
            q.append((nb, p + [s]))
    return None


# ---------------------------------------------------------------------- 自测
class GridWorld:
    """带墙网格；符号→方向 的映射被打乱（编码未知）"""

    def __init__(self, size, walls, start, goal, symbols, rng):
        self.size, self.walls, self.goal = size, set(walls), tuple(goal)
        self.pos = tuple(start)
        dirs = [(0, 1), (0, -1), (1, 0), (-1, 0)]
        perm = dirs[:]
        rng.shuffle(perm)
        self.map = dict(zip(symbols, perm))
        self.symbols = list(symbols)

    def observe(self):
        return self.pos

    def act(self, s):
        d = self.map[s]
        nb = (self.pos[0] + d[0], self.pos[1] + d[1])
        if 0 <= nb[0] < self.size and 0 <= nb[1] < self.size and nb not in self.walls:
            self.pos = nb

    def done(self):
        return self.pos == self.goal


def _connected(size, walls, start, goal):
    q = deque([start]); seen = {start}
    while q:
        x, y = q.popleft()
        if (x, y) == goal:
            return True
        for dx, dy in ((0, 1), (0, -1), (1, 0), (-1, 0)):
            nb = (x + dx, y + dy)
            if 0 <= nb[0] < size and 0 <= nb[1] < size and nb not in walls and nb not in seen:
                seen.add(nb); q.append(nb)
    return False


def selftest():
    print("[selftest] 模型→搜索 + 编码反推")
    ok_all = True
    for seed, extra_walls in ((1, []), (2, [(0, 1), (1, 1), (2, 1)]), (3, [(2, 2), (2, 3), (3, 3)])):
        rng = random.Random(seed)
        size = 8
        walls = [(rng.randrange(size), rng.randrange(size)) for _ in range(10)] + extra_walls
        walls = [w for w in walls if w not in [(0, 0), (7, 7)]]
        while not _connected(size, set(walls), (0, 0), (7, 7)):   # 保证可解，否则换图
            walls = [(rng.randrange(size), rng.randrange(size)) for _ in range(10)] + extra_walls
            walls = [w for w in walls if w not in [(0, 0), (7, 7)]]
        symbols = ["#", "@", "%", "&"]                  # 语义未知的四个符号
        env = GridWorld(size, walls, (0, 0), (7, 7), symbols, rng)
        res = solve(env, symbols, max_steps=900)
        ok_all &= res["done"]
        print(f"  seed={seed} 到达目标={res['done']} steps={res['steps']} "
              f"学到的映射={ {k: v for k, v in res['mapping'].items()} }")
    print("[selftest]", "全绿" if ok_all else "失败")
    return 0 if ok_all else 1


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(); sys.exit(selftest())
