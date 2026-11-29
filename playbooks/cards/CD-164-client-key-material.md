# CD-164 客户端包里的密文+密钥素材：组合搜索而不是猜算法
- **触发条件**
  - 客户端分发物（APK / Electron app.asar / .app / 桌面二进制）里有一段**高熵密文**
    （`res/raw`、`assets`、DEX `fill-array-data`、asar 里的 .bin）；
  - 包里同时有 Base64 常量、短 ASCII 串、签名证书、数字/hex 常量；
  - 明文是 flag 形态或长可打印文本。
- **判据**
  - 纯客户端加密 = 攻击者拥有全部输入，所以**不需要读懂算法**：把素材收齐、组合、逐字节试，
    再用明文形态（`xxx{...}`/可打印率）筛，最后回环加密自证。
  - 三个最高频误判：Base64 少 `=` 填充；证书哈希**算成整段 PKCS#7**（必须只取单张证书 DER）；
    只用了两层里的**一层**（seed 与证书摘要必须同时参与）。
- **命令**
  - `tools/keyforge.py apk <file.apk> --prefix 'flag{'`
  - `tools/keyforge.py asar <app.asar>` / `dir <解开的目录>` / `file <二进制>`
  - 只取证书：`tools/keyforge.py pem <META-INF/*.RSA>`（打印 sha256/sha1/md5/b64 body）
  - 素材没搜全时：`harvest ... --json inv.json` → 手工补 `--material` 后再 `solve`
- **覆盖的变换**：循环 XOR / 单字节 XOR / 逐字节循环移位后 XOR / 加减 / RC4 /
  AES-ECB/CBC；素材变换：raw、b64 解码、hex、sha256/sha1/md5、rot13、大小写、
  证书 DER 及其摘要、JS 常量与派生函数返回值。
- **坑**
  - 多 dex：密文可能不在 `classes.dex`（keyforge 会扫全部 dex）；
  - DEX 内联数组要按 `fill-array-data` payload 解析，别按字符串搜；
  - 长度对不上先怀疑"读错密文"而不是算法。
- **预算**：素材 + 搜索一次 ≤ 2 分钟；两轮无强命中 → 先补素材（证书/多 dex/assets），
  再手工读反汇编确认算法。
