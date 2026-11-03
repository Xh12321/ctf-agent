# CD-100 JWT 签名"复用"（依赖固定版本的库）

- **触发指纹**：`requirements.txt` 里出现 `python_jwt==3.3.1` / `pyjwt==3.3.x`（精确 pin），
  或服务端校验后仍信任 payload 里的 `alg`/`jwk`。
- **30 秒判决**：`tools/fingerprint.py .` 命中 `pyjwt-333`（权重 30）；或直接
  `grep -rn "python_jwt\|jwt.decode" .`。
- **破局动作**：CVE-2022-39227 型——把原 token 拆成 `header.payload.` + 伪造 claims，
  用库自身的签名复用路径重打包，**不需要密钥**。伪造后本地先跑一次 `jwt.decode` 确认库认。
- **反例/坑**：①服务端若用 `algorithms=["HS256"]` 白名单则注入 `alg:none` 无效（g-37 实测被拒）；
  ②g-37 需要 raw socket 手写 HTTP，requests 会被前置代理改写 header。
- **出处**：g-30 / g-37（web 系列），`playbooks/web.md §JWT`。
