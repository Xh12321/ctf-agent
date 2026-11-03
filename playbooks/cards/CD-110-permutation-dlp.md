# CD-110 置换群/矩阵群上的 DH：循环分解，别当数论题

- **触发指纹**：自定义类实现了 `__mul__` / `__pow__`（快速幂 `power//=2`），
  群元素是 `list(range(50000))` 的排列；`assert set(mapping)==set(range(len))`。
- **30 秒判决**：看到 `Permutation` + `g**a, g**b, A**b` → 这是 Diffie–Hellman，
  但底数是**置换**，离散对数退化成循环结构问题。
- **破局动作**：
  1. `g` 的循环分解：把 mapping 拆成不相交轮换，得到每个点的**阶**（lcm 为群阶）；
  2. 对每个轮换独立求"走了几步"（等价于单轮换上的 DLP，直接 `(b - a) mod len`）；
  3. 用 CRT 合并各轮换的模数 → 得到 `a`（或直接用 `pow(A, a, ...)` 复原共享置换）；
  4. 共享置换 `C.mapping` 是 Python `tuple` → `hash()` 有**进程内随机化**，
     **必须在同一进程内**复算（用 `PYTHONHASHSEED=0` 固定，或直接把 tuple 序列化复现）；
  5. `sha256(long_to_bytes(hash(tuple)))[16:32]` 作 AES-CBC 密钥。
- **反例/坑**：`hash()` 跨进程不一致是本族最大的静默失败源——本地算出的明文像乱码时，
  先怀疑它，别怀疑 AES 参数。
- **出处**：g-33（300，0.5 min）。
