# CD-209 密码/编码题：先认链，再选攻击

- **触发条件**：附件或题面给密文/密钥/加密脚本/压缩包密码；出现 base64/hex/rot、AES、RSA、zip/rar 加密、哈希。
- **判据（按顺序，不要跳步）**
  1. **编码链**：`file`/首字节判断；base64→hex→rot→url 逐层解，解到可读或到二进制为止（写个循环脚本，别手点）。
  2. **对称**：看到 AES/`Crypto.Cipher` 先定模式——ECB 看重复块（16 字节对齐、相同密文块），CBC 找 IV/异或；密钥常硬编码在脚本/二进制 strings 里。
  3. **压缩包加密**：有明文文件（如已知 PNG 头/说明.txt）→ **ZipCrypto 明文攻击**：
     `bkcrack -C enc.zip -c known.txt -p plain.txt`（已知明文 12 字节起），拿到 key 后 `-k ... -U out.zip pass`。
     没有明文→先 `zip2john` + hashcat/john 字典；rar/7z 同理。
  4. **RSA**：`n,e,c` 先算 `e` 是否小、`n` 是否可分解（factordb 离线不可用就试小因子/共模/低指数开方）；`openssl rsa -pubin -text` 看结构；不要一上来穷举。
  5. **哈希/口令**：`hashid`/`hashcat --example-hashes` 认模式，再用小字典；禁止全库喷洒。
  6. **自定义加密脚本**：先跑通加密方向（正向），再反推；能代数化就代数化（z3）。
- **命令**
  - `bkcrack -C x.zip -c readme.txt -p readme.txt`；`zip2john x.zip > h.txt; john h.txt`
  - `python -c "from Crypto.Cipher import AES; ..."`（pycryptodome 已装）
  - `openssl enc -d -aes-128-cbc -K <hex> -iv <hex> -in ct.bin`
  - `python -m uncompyle6 x.pyc`（pyc 反编译）
- **坑**
  - ECB 的块重复是特征，不是"加密坏了"；
  - 明文攻击需要 ≥12 字节已知明文，且偏移要对；
  - 不要用在线 factordb（比赛常断网），先试小因子/费马分解。
