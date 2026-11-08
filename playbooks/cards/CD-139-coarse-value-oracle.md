# CD-139 值域粗粒度预言机：无回绕标定二分

- **触发条件**
  - RSA 型：拿到 `n, e, ct = m^e mod n`，可提交任意 `ct·f^e mod n`；
  - 解密结果只回一个**值域函数**，不是明文本身：
    `bitlen(v)` 的奇偶 / `ceil(bitlen(v)/2)` 的奇偶（等价于"走位终点坐标和"的奇偶）/ 精确 `bitlen`。
- **唯一正确姿势：避开模 n 回绕。**
  `v = m·f` 且 `m·f < n` 时，`bitlen(v)` 就是 `m` 与阈值的**大小比较**。
  用 `2^k / 4^k` 之类必回绕的乘子去凑结构，会把干净的比较信号搅成伪随机量，
  随后任何统计/周期/相关性分析都只会得出"看起来随机"——**这不代表题不可做**。
- **K 的双重约束（两条都满足才算能打）**
  1. **无回绕**：`m_max·f < n` ⇒ `K <= nbits - 3`；
  2. **分割点分辨率**：可达阈值阶梯步长 `≈ T²/2^K`，要 `<= 1` ⇒ `K >= 2·pt_bits`。
     只满足第 1 条（例如取 `K = pt_bits + 24`）会卡在约 `pt_bits-24` 位宽度上**永远收不拢**。
  可解前提：`2·pt_bits <= nbits - 3`。
- **谓词与 K 的奇偶**：`bitlen` 奇偶 → K 任意；`ceil(bitlen/2)` 奇偶 → **K 必须偶数**。
- **真值自证（零成本、必须做）**：收敛后 `pow(cand, e, n) == ct`；不过就平移初始位宽重试（b±1..±3）。
- **命令**：
  ```
  python3 tools/coarsebisect.py plan --nbits 1024 --pt-bits 128 --pred ceilhalf_parity
  python3 tools/coarsebisect.py run --adapter my_svc.py --n <n> --ct <ct> --bits 128
  ```
  适配器只需一个函数：`oracle(f) -> 观测量`（内部负责把 `ct·f^e mod n` 提交给服务）。
- **预算**：约 `pt_bits` 次查询；明文位宽未知时按 ±3 试，最坏多花几倍。
- **关联**：`tools/oracle.py plan --kind rsa_parity` 只覆盖**精确 LSB 回绕位**；
  本卡覆盖更弱的「值域粗信号」，两者不要混用建模。
