# CD-165 原生层：so 硬编码密钥 + 自定义帧重放
- **触发条件**
  - APK 带 `lib/*/*.so`，`strings` 命中 `expand 32-byte k` / `hmac` / 协议魔数；
  - 抓包是二进制帧：`magic + version + timestamp + nonce + ciphertext + tag`；
  - 客户端有环境检测/加固，但服务端只校验"请求能不能被正确密钥构造"。
- **判据**
  - 检测只决定客户端**愿不愿意发**，不是服务端安全边界：静态取到密钥即可完全离线构造，
    不需要真机/不需要 hook。
  - 角色（请求加密/请求 MAC/响应加密/响应 MAC）不知道也能定：**用响应 HMAC 自证**，
    逐个角色排列试，只有"响应能验签"的那组是对的。
  - ChaCha20 的 nonce 长度别猜：12B 补 4B counter=0，8B 变体同理。
- **命令**
  - `tools/nativeproto.py scan <libxxx.so|apk>` → 候选密钥（按离密码学常量距离排序）
  - `tools/nativeproto.py frame --sample <抓包hex>` 反推字段边界
  - `tools/nativeproto.py replay --url .. --keys-hex 'k1,k2,k3,k4' --auto-role`
  - 时间戳窗口：用当前时间；device 串：`--plain 'ts:8le,ascii:...'`
- **坑**
  - tag 覆盖范围可能是 `head||ct`，也可能不含 version——两种都试；
  - 请求/响应密钥用反 → 表现为"MAC 通但解密乱码"；
  - `.so` 常量按 4 字节对齐扫，找不到用 `--align 1`（代价 4 倍时间）。
- **变体**：接口要 `payload/proof/seal` 三元组（非二进制帧）时，改用
  `tools/templates/webcrypto_proof.py run --config cfg.json`（GCM 顺序 × HMAC 对象矩阵；
  先补 `Sec-Fetch-Site`/`X-App-Resource` 等伪造头）。
- **预算**：scan+replay 10 分钟；角色穷举 ≤ 24 组，失败先核对帧边界。
