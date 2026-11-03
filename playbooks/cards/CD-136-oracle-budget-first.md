# CD-136 开打前先问三个预算问题（P9 的总闸门）

- **触发指纹**：任何"可以反复问服务/反复加密"的题（crypto oracle、SPN、CRC、RSA）。
- **30 秒判决**：`python3 tools/oracle.py plan --kind <rsa_parity|rsa_cmp|crt_noise|integral> ...`
  → `enough` 就打/`tight` 想优化/`hopeless` **立刻换建模**（退出码 3）。
- **三问**：
  1. **每次问能拿多少 bit？**（奇偶 1 bit、k 选 1 是 log2(k)、整块密文是 block）
  2. **总共需要多少 bit？**（密钥/明文位数，别忘了前导零这笔隐形成本）
  3. **配额按什么计？**（请求数？block 数？命中数？——g-27 是 block、只花 2%）
- **反例/坑**：P9 三道 crypto 全部栽在第 1 或第 3 问：g-01 自由度算错（以为够不着，
  实际 12n 差分够）、g-26 把预算算成 1920（实际 1024）、g-27 以为要爆 2^96（实际 1024 block）。
  **"预算不够"经常是建模错，不是题不可做** —— 判 hopeless 前先换一次建模再判。
- **出处**：g-01 / g-26 / g-27 → `tools/oracle.py --selftest`（含与 `polygf2.budget` 的口径交叉校验）。
