# CD-175 PoW 门与位宽回绕：先算账再发请求
- **触发条件**
  - 登录/注册前返回挑战：`sha256(prefix+nonce)` 以 `0000` 开头、`difficulty=4`、hashcash；
  - 商品/订单对总额两套算法：校验 64 位、结算 32 位；数量调大后价格变 0/负数/极小。
- **判据（PoW）**
  - 难点不是算力而是**难度语义**：`0000` 是 4 个十六进制零（16 bit）还是 4 bit；
    nonce 十进制还是 hex；`prefix+nonce` 还是 `nonce+prefix`。
  - 本地 verify 不过的 nonce 一定不要发；verify 过服务端仍拒 = 拼接/进制错。
- **判据（回绕）**
  - 回绕是**静默取模**：`settled = (Σ subtotal) mod 2^32`，再按有符号解释。
    要找 q 使 int64 总额过门槛、int32 结算落小额。
  - 两种口径分开算：①每行小计先落 int32（乘法回绕）；②小计 int64、累加落 int32（加法回绕）。
  - 一价商品无解先看 `gcd(price, 2^32)`：不整除目标余数 → 数学上到不了。
- **命令**
  - `tools/pow.py solve --challenge-url http://h/api/pow --post 'nonce={N}'`
  - `tools/wrapcalc.py plan --unit-price 10000 --threshold 1000000 --max-settled 10000`
  - `tools/wrapcalc.py residues --price 10000`（可达余数/gcd 证据）
- **坑**
  - PoW 的 nonce 常要求 hex 串或带前缀；`--charset hex` / `--mode suffix`；
  - 回绕题先确认单位（分/元）与每行小计是否单独落库；
  - 构造出的数量可能很大，接口是否有数量上限要先查。
- **预算**：PoW ≤ 24 bit 秒级；回绕搜索 ≤ 100 万次，无解立刻换价位/口径。
