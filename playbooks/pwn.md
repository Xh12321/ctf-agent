# Pwn Playbook —— 二进制利用标准流程

> 来源:实战复盘。核心教训:归因靠证据不靠猜、工具现搓是最大时间黑洞、
> 链里"偏移"和"字面量"混用会产生"函数不阻塞"级别的玄学。

## 0. 环境自检(开题 30 秒)
```
python3 tools/rop.py scan ./bin      # gadget 一览(仅可执行段,自动排 DWARF)
python3 tools/rop.py got  ./bin      # GOT 槽(PIE 无 leak 时的调用通道)
python3 tools/rop.py str  ./bin /bin/sh   # 映射段内 NUL 串(有→直接用,无→staging)
```
沙箱无 gdb/strace/pwntools 时,一切调试走 `tools/dbg.py`:
```
python3 tools/dbg.py sys    ./bin < payload    # syscall 追踪(带 errno 解码)
python3 tools/dbg.py triage ./bin < payload    # 崩溃现场分类
python3 tools/dbg.py peek   ./bin 0xGOT [--after-write N]
```

## 1. 崩溃/异常归因(铁律:证据先行)
1. **先跑 triage 再理论化**:si_addr/rip 落在哪个映射区、什么权限,
   脚本判(`rop.py`/`dbg.py` 内置),**禁止心算十六进制量级**;
2. 常见误诊对照:
   - "段错误在 strlen/execvp 内" → 十有八九是**参数指向未映射地址**
     (如 DWARF 段字符串、野指针),不是 IFUNC/CET/对齐;
   - "read/write 不阻塞" → 先看 syscall 追踪里的**实际三元组和 errno**
     (fd 是 base 级大数 = 参数构造错,EBADF/EFAULT 概率 100%);
   - "ROP 链执行了但函数行为诡异" → **单步追链**(`dbg.step_trace`),
     逐 gadget 打印弹出值,第几步污染一目了然;
3. 连续 2 个假设被否 → 停,回证据 dump。

## 2. 静态测绘(一次入库,禁止重扫)
- 泄露点→base 公式、帧布局(buf 偏移→ret 距离)、寄存器残留;
- 映射区范围(LOAD 段)、可写区、GOT 槽、 gadget 偏移;
- 全部写进挑战目录 `facts.py`(常量+注释+验证日期),exploit 只 import。

## 3. 利用构建
- **链构建只用 `rop.Chain`**:gadget/GOT/BSS 用 `.g()`(+base),
  字面量(fd/size/flag)用 `.v()`(原样)——从构造上杜绝 base 污染;
- `ch.check_alignment(ret_slot_mod16)`:call 槽入口须 rsp%16==8,
  不齐垫 `ret`(奇偶互换);
- 无 syscall gadget → **GOT 间接调用**:`pop rax; GOT_x; jmp [rax]`;
- 映射区无 NUL 结尾命令串 → **read-staging**:
  `read(0, BSS, N) 阻塞收 stage2 → execvp(BSS, BSS+8)`,
  stage2=`b'/bin/sh\0'+p64(BSS)+p64(0)`,**延迟 0.5-1.5s 单独发**
  (防目标侧 BufReader 预取吞掉);

## 4. 三段式验证(上实弹的门票)
1. **阶段0 oracle**:构造逻辑对已知输入自检(payload 解码回读逐槽核对 /
   约束矩阵 A@x_true==b);
2. **阶段1 本地端到端**:本地起目标,完整走链,**assert 最终效果**
   (shell 里 `echo MARKER_$((41+1))` 必须回显),不能只验证"函数被调用";
3. **阶段2 远端**:同脚本换 host;失败先怀疑环境差异,不推翻链。

## 5. ptrace 调试注意事项(工具已内置,知其所以然)
- PEEKDATA 需 tracee 处于 stopped;restype 必须 c_long;
- SYSCALL 模式收输出要"收割-恢复紧循环"(Rust 运行时 150+ syscall 才到
  banner,慢循环会假超时);
- **验证 shell 时最后必须 `detach()`**——否则 execve 撞 ptrace
  exec-trap,shell 被调试器冻住(表象:"shell 起了但没输出")。
