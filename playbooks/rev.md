# Rev Playbook —— 静态定型,动态取证,状态外提

> 来源:实战复盘。rev 题三类死亡螺旋:黑盒乱试 CLI(其实静态两分钟
> 定型 IO 模型)、只看 stdout 漏掉 stderr 流、状态在内存里却硬啃汇编。
> 核心思想:**能观测就不逆,能 dump 就不重算,能 XOR 就不推时序。**

## 1. SOP(顺序不可颠倒)
1. **triage.py 第 0 步**(任何交互前):架构/PIE/静态/strip/语言/壳/
   imports 分类/**信号处理器表**/init_array/下一步建议;
2. 有壳先脱(UPX→官方 upx -d),Go 先 gore.py 恢复符号,再回到 1;
3. **main 定位**(triage 已给):静态读 main 定 IO 模型——
   - 读多少字节?从哪读(stdin/文件/网络)?
   - 输出走哪(stdout/stderr/文件)?**等长读入+比较 = 密钥流题**(§3);
4. 只在逻辑确实读不懂时才动态(§2),动态只做**取证**(拿状态/密钥/
   中间值),不做穷举;
5. 卡死回雷达:`radar.md` §1-§2 逐行对。

## 2. 动态观测(优先级从被动到侵入)
1. **procplay.py**(双管道分收):stdout/stderr 都收、打标签;
   Go 的 log 走 stderr——只看 stdout 误诊"零输出"的教训要刻在脑门;
2. **obs.py**(被动 /proc/pid/mem,零 ptrace 干扰):
   - `read(vaddr)` 自动加 PIE bias;`scan` 正则扫可写区找标记;
   - `stride_scan` 变 stride×相位:找等距结构(实体表/记录数组),
     **伴生字节任意值,别只试 char\x00 交错**;
   - 竞态敏感就用 `stop/cont`(WUNTRACED 同步,勿 waitpid(0));
   - **Go 目标一律优先 obs**(ptrace 遇 SIGURG 断流/卡死);
3. **dbg.py**(ptrace,最后手段):syscall 流看 IO 协议;崩溃 triage;
   注意 pump_until 正常返回保证 tracee 在跑,sys_events 才不会死锁;
4. **信号驱动 VM/状态组装型**:triage 信号表 → 找 exit 调用点 →
   `patch.py hang()`(eb fe + nop,n=指令序列精确长度,expect 旧字节
   断言)→ 进程永驻 → obs dump 组装出的状态。

## 3. 状态外提三板斧(比逆向快一个量级)
1. **输出 XOR 已知输入**:给满长度已知输入(如全 'A'),程序输出
   (成功/失败提示之外的任何与输入等长的变换结果)XOR 输入 = 真实
   密钥流/变换流——**绕过所有 counter/nonce 时序问题**;
2. **dump 运行态**:self-modifying/解密后数据(存档/实体表/密钥),
   SIGSTOP 下读,读的是"已经解开"的形态;
   - 陷阱:dump 到的流密码 state 可能 counter 已推进,与自算块对不上
     时**勿纠结时序**,回到板斧 1;
3. **自玩通关**:游戏类让程序自己跑到通关态,直接读解密后的存档/
   胜利分支数据。

## 4. 家族速查
- **stripped Go**:pclntab(gore.py;magic 0xFFFFFFF1,nfunc@8,
  textStart@24,funcnameOff@32,**pclnOff@64 易错**);字符串是
  (ptr,len) 无终止符,别 strings 硬扫;bufio EOF 会 panic;
- **UPX/壳**:GitHub 拉 official upx -d;自制壳先找 OEP 再 dump;
- **自制压缩器**:逐桶计数 + 位置表,不是通用算法;
- **flecs/ECS**:SIGSTOP + /proc/pid/mem 扫实体数组(stride_scan);
- **信号 VM**:多 signal() 注册 + handler 内状态组装 → §2.4;
- **流密码(ChaCha 类)状态恢复**:dump state(key/nonce/counter)
  → 若密钥是静态常量更好,直接 §3.1 推密钥流;
- **Verilog/硬件描述**:源码在手就是白盒,逆推运算链纯代数;
- **多阶段解码链**(邮件/杂项):写递归 walker 而非手工逐层。

## 5. 不明字节串 → 结构假设（v2）

逆向题最后常落到"手里有一串看不懂的字节"。别蛮力猜：

```bash
tools/blobfit.py --hex <hex>     # 配对/去交织/位平面/XOR/变换，打分排序
tools/blobfit.py --file <path> --top 5
```

判据点：可打印率、flag 前缀、`{}`、熵带，以及"下标是否构成完整置换"（+30 分）。 某题的 58 字节密文：配对假设 148 分、次名 50 分、随机数据最高 50 分不误报。

**配套 CD-114**：Verilog/位运算链式电路 → 从比较常量反向逐级求逆，别写求解器。

## 5. 实弹纪律
- patch 必须 expect 旧字节 + 精确长度(patch.py 已内置,手搓切片
  错位废两轮的教训);
- ct/key 类关键数据**永远从文件现读**,不信道听途说的手抄值;
- dump 出的结构先 hexdump 人工确认边界,再写解析(obs 只给观测
  不给假设);
- 解完 retro:technique 回填本册,新家族进 radar.md。

## 6. 客户端包（APK / Electron asar / 桌面）——v3

**第一动作不是反汇编，是收素材**：客户端加密的全部输入都在包里。

```bash
tools/keyforge.py apk <app.apk> --prefix 'flag{'
tools/keyforge.py asar <app.asar>      # Electron：先解包再搜
tools/keyforge.py dir <解开的目录>
```

- 素材包括：`res/raw`/`assets` 高熵文件、DEX `fill-array-data` 数组、Base64 常量、
  短 ASCII 串、数字/hex 常量、签名证书（**只取单张 DER**）及其 sha256/sha1/md5/b64；
- 变换自动枚举：循环 XOR、单字节 XOR、逐字节循环移位 XOR、加减、RC4、AES-ECB/CBC；
- 组合自动枚举：单素材/变体、两素材异或（seed⊕证书摘要型）、字符串+数字拼接；
- 明文判据：flag 形态优先，其次长可打印；命中打印 recipe 并可回环复算。

**密钥在 JS 里运行时拼出来**：`tools/jseval.py sweep main.js` → `func --name derive*`；
**原生 .so 硬编码密钥 + 自定义帧**：`tools/nativeproto.py scan` → `replay --auto-role`
（响应 HMAC 自证角色，不需要真机/hook）。

**坑**（全是真实误判源）：
1. 证书哈希算成整段 PKCS#7 —— 必须只哈希单张证书 DER；
2. Base64 缺 `=` 填充（43/44 字符常量）；
3. 两层密钥只用了其中一层；
4. 多 dex：密文不在 `classes.dex`；
5. 对二进制密钥做 rot13 会造出"看起来像 flag"的假明文。
