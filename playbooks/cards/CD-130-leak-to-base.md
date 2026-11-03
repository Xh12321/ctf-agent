# CD-130 已知泄漏 = 立刻换算基址，不要先发 payload

- **触发指纹**：banner 打印 `Something is leaked: 0x...`，且二进制是 PIE。
- **30 秒判决**：`python3 tools/binleak.py base --leak 0x... --offset 0x...`，
  基址必须 `% 0x1000 == 0`；**不对齐就说明偏移或泄漏有一个错了，此时任何 payload 都是浪费**。
- **破局动作**：
  1. `binleak.py elf ./bin` 一眼拿 PIE/strip/debug_info/canary/`system@plt`/`/bin/sh`；
  2. `binleak.py sym ./bin CHOICE` 取符号偏移（未 strip 时直接可用）；
  3. `binleak.py reach --buf 400 --call-size 0x400` 算溢出量（624）；
  4. `binleak.py payload --file p.bin --banned 0a` 发之前先验字节；
  5. Rust 无 `system@plt` → 走 `execve` syscall ROP（`POP_RAX=59, POP_RDI=BINSH, POP_RSI=0`）。
- **反例/坑**：`read()` 遇 `0x0a` 停止，payload 里混进 0x0a 会被截断，表现为"随机崩"，
  很容易被误判成偏移找错，于是又去猜栈偏移——**先查禁用字节，再谈偏移**。
- **出处**：g-04（600，23.8 min 未通关）→ 实测 `CHOICE=0x7a03c`、无 `system@plt`、含 `/bin/sh`。
