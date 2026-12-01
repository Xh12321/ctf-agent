# CD-204 纯附件题：先分诊，再按类型选工具

- **触发条件（只看行为）**
  - 题目 `has_scene=false`、无靶机地址；workspace 里有 `challenge/` 附件；
  - 已生成 `challenge/TRIAGE.txt`（文件类型/大小/解压结果），或附件是 zip/tar/apk/elf/pcap 等。

- **判据（先分类，再动手，不要一上来就 strings 一整天）**
  0. **第一步永远先 `cat challenge/TRIAGE.txt`**（文件类型/大小/解压结果已生成），再决定用哪条命令。
  1. **看 TRIAGE.txt**：类型、大小、是否已解压；先 `file` 复核一遍。
  2. 按类型分流：
     - **可执行/固件**（ELF/PE/MachO/UPX）→ 逆向流程（见 CD-205）；
     - **APK/HAP/小程序** → 移动流程（apktool/aapt2/jadx/render.py）；
     - **流量包**（pcap/pcapng）→ `tshark` 提取协议/文件：`tshark -r x.pcap --export-objects http,out`；
     - **图片/音频/文档** → 隐写/取证：`binwalk`、`exiftool`、`steghide`、`zsteg`、`foremost`；
     - **文本/代码**（php/py/js/sql）→ 源码审计（CD-201/SOP 的 web 思路）；
     - **数据库/备份** → 直接打开（sqlite3/mysql/redis）。
  3. **先跑起来再分析**：能执行的先执行（加 sandbox/超时），看报错和提示，往往比静态快。

- **命令**
  - 分诊：`file challenge/*`、`ls -la`、`unzip -l`、`tar -tf`
  - 隐写：`binwalk -e`、`foremost`、`exiftool`、`zsteg`、`steghide extract`
  - 流量：`tshark -r x.pcap -Y http`、`tshark --export-objects http,out`
  - 代码：`grep -rnE "flag|exec|system|include|deserialize" .`
  - 可执行：`chmod +x && ./x`、`ltrace/strace`、`checksec`

- **坑**
  - 附件里可能套娃（zip 里 zip、图片里藏 zip）→ 解压后继续 `file` 递归；
  - 大文件先看头部（`xxd | head`），不要整文件 strings；
  - 附件题不占靶机额度，**优先并行做**，往往是高分来源。

- **前端/网页附件（SPA、小程序 webview）**
  - 先渲染：`python tools/render.py <url> --json`（拿渲染后文本/标题）；
  - 看前端变量：`python tools/render.py <url> --eval "document.cookie"`，也可 eval
    `localStorage`、`window.__INITIAL_STATE__`、`JSON.stringify(window.__NUXT__)`；
  - 有登录/搜索框：`python tools/render.py <url> --form "#user,admin" --form "#pass,123456" --click "text=登录" --wait 2000 --eval "document.body.innerText"`；
  - 截图留证：`--shot /tmp/x.png`（渲染后整页）。
