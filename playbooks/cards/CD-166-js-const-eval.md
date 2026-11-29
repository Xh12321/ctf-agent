# CD-166 JS 打包应用：常量表达式与派生函数真跑一遍
- **触发条件**
  - 逻辑在 Electron/asar/前端 bundle 里；密钥"运行时拼出来"，grep 不到明文；
  - 代码里有 `((0x5A^0x3C)*3).toString(16)`、`atob(...)`、`String.fromCharCode(...)`、
    `Uint8Array.from([0x..])`。
- **判据**
  - 手算常量表达式必踩四个坑：位运算优先级、`>>` vs `>>>`、`toString(16)` 小写、
    字符串拼接顺序。**用 node 真跑**比手算可靠。
  - 派生函数常常零参且无副作用：放进 vm 沙箱（stub require/window）直接调，拿返回值当素材。
- **命令**
  - `tools/jseval.py sweep main.js --json`（常量/拼接/atob/fromCharCode/hex 数组）
  - `tools/jseval.py func main.js --name _deriveKey`
  - `tools/jseval.py nodes main.js` 找入口函数名
  - 结果喂 `tools/keyforge.py`（apk/asar 会自动调用 jseval）
- **坑**
  - 不要对二进制密钥做 rot13——字母↔字母会造出"看起来也像 flag"的假明文；
  - `func` 只支持同步零参；异步/带参函数手工改 `--args` 或按源码复现。
- **预算**：一个文件 ≤ 5 分钟；sweep 无命中说明密钥不在常量层，转反混淆/断点。
