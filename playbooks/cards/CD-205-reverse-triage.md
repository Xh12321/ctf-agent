# CD-205 逆向：先认壳与语言，再决定工具

- **触发条件**
  - 附件是 ELF/PE/MachO/APK/HAP/.jar/.pyc/.dex/.class；
  - `file` 显示 stripped / packed（UPX、ASPack、自定义壳）；
  - 程序要求输入 key/password/序列号，或打印 "wrong"。

- **判据（30 秒内做三件事）**
  1. `file` + `strings -n 6 | head -50`：认语言（Go/Rust/Python/C#/Java）、认壳（`UPX!`）、找明显字符串（flag、wrong、key）。
  2. 有壳先脱：`upx -d`；非 UPX 壳看 `binwalk`/入口点判断，必要时直接跑（很多题壳不影响行为）。
  3. 判类型：
     - **ELF/PE 原生**：先用 `objdump -d`/`r2` 看主函数，再决定是否上 angr；
     - **Go**：`go version -m`、strings 里找 `main.`；
     - **Python 打包**（pyinstaller）：`pyinstxtractor` 思路解包 `.pyc`；
     - **.NET**：`dnfile`/`dncil`（已装）读 IL；
     - **Java/JAR**：`jadx`/`javap`/`unzip` 看 class；
     - **APK**：`apktool d`（smali）+ `aapt2 dump`，密钥常在 `assets/`/`res/raw/`；
     - **HarmonyOS HAP**：本质 zip，`.abc` 是 ArkTS 字节码，先解包找 `module.json`/资源/明文密钥；
     - **智能合约**：直接读源码或字节码反编译。

- **命令**
  - `upx -d x` / `binwalk -e x` / `strings -n 8 x`
  - `objdump -d -M intel x | head`、`r2 -A x`（若有）、`gdb -q x`
  - `python -m angr`（符号执行，慢；先缩小输入范围）
  - APK：`apktool d -f x.apk -o out && aapt2 dump badging x.apk`
  - 动态：`ltrace -f ./x`、`strace -f ./x`、`./x < input`

- **坑**
  - 不要一上来 angr（容易爆炸）；先看字符串/常量/比较逻辑；
  - 反调试/反 VM 先 `strace` 看它查什么；
  - APK 加固（360/腾讯乐固）先脱壳，别死磕 smali。
