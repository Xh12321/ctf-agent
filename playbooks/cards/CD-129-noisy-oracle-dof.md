# CD-129 带噪 oracle：先重算自由度，再谈信息量

- **触发指纹**：服务对同一个秘密做带噪回显（每次 k 个候选、仅 1 真），且**允许你选模数/多项式**。
- **30 秒判决**：`python3 tools/oracle.py plan --kind crt_noise --groups <q> --deg <d> --secret-bits <B>`。
  返回 `hopeless` 才止损；返回 `enough` 说明**只是没找到那组差分**。
- **破局动作**：
  1. 用 `tools/polygf2.py` 建 CRT 基 `e_i`（`e_i≡1 mod f_i, ≡0 mod f_j`）；
  2. 套差分恒等式 `secret + Σ c_{i,0}e_i = Σ (c_{i,j}−c_{i,0})e_i`，
     把噪声基向量 13n → 12n，可恢复维数 **3n → 4n**（n=133 时 399 → 532 bit）；
  3. 差值集**已知**（每组 3 个候选 → 差值只有 2 个可能值）→ 引入 2q 个 0/1 标量 t，
     整个问题变成纯 GF(2) 线性方程组，**不需要 3^q 枚举**；`solve_gf2()` 秒级出解。
- **反例/坑**：`Σ c_i·e_i` 的次数会超过 `Πf`，**必须 mod Πf 归约会**，否则等式不成立
  （我们因此白跑了一轮）；解向量回填 secret 时只能取前 `secret_bits` 位，别把 t 位 OR 进去。
- **出处**：g-01（900，67 min 未通关）→ `tools/polygf2.py --selftest` 512-bit 端到端 0.6 s。
