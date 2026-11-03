# CD-115 二进制里的 ChaCha20 + 反调试：静态拿三件套

- **触发指纹**：可执行文件里出现 ChaCha20 常量 `expand 32-byte k`、`sigaction`/`ptrace` 调用。
- **30 秒判决**：`strings` 找 `expand 32-byte k`；`objdump -d | grep sigaction` 确认反调试。
- **破局动作**：**不要运行目标**（CD-106）。静态定位三件套：
  1. 32 字节 key：通常紧邻常量初始化，在 `.data`/栈初始化序列里成组出现；
  2. 12 字节 nonce + 密文长度：常与 key 同一结构体；
  3. 用 `pycryptodome` 的 `ChaCha20.new(key, nonce)` 本地解，肉眼验 flag 格式。
  g-22 就是 key/nonce/密文三者在同一个初始化块里。
- **反例/坑**：反调试（信号/signal handler）只在运行时生效，**静态分析天然免疫**——
  这也是"先静态"的另一个理由。
- **出处**：g-22（500，2.0 min）。
