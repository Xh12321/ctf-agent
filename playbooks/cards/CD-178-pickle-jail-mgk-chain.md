# CD-178 pickle 沙箱：保护代码自己就是逃逸面（mgk 属性链）

- **触发指纹**：自定义 `Unpickler`，`find_class` 只允许 `__main__` 取属性，
  且禁用 `REDUCE`/`NEWOBJ`/`INST`/`OBJ`/`EXT*` 等"危险 opcode"；
  `__setattr__`/`__getattribute__` 也被替换成自定义函数。
  **关键判据：保护逻辑自身的实现里出现了属性链**（如
  `object.mgk.nested.__import__`），而不是直接 `import`。
- **30 秒判决**：先读保护函数的**实现**，而不是只读它的**黑名单**。
  问一句："这段保护代码靠什么拿到内建？它依赖的每个属性是不是也在
  `find_class` 的允许范围内？" 若保护代码依赖的属性名可被 `GLOBAL` 取到 →
  直接用同一条属性链拿到 `__import__` / `builtins`，不需要 `REDUCE`。
- **破局动作**：
  1. 抄下 `find_class` 的白名单模块（常是 `__main__`）与黑名单关键词；
  2. 读保护函数源码，找出它自己用的每个属性路径（`object.mgk.nested.__import__`
     这类"看起来无害"的链）；
  3. 用 `GLOBAL <模块> <属性>` 逐段取到链中间对象，再用 `BUILD`/`SETITEM`/
     `SETATTRS` 改状态或注入别名；
  4. 一旦拿到 `builtins.__dict__`，`__import__('os').system(...)` 即可；
  5. 被禁 `REDUCE` 时用 `BUILD` + `__setstate__`、或 `SETITEM` 写
     `obj.__dict__` 达成等价调用。
- **反例/坑**：
  - 只在黑名单上做字符替换（`os` → `o\u0073`）多半无效——`find_class`
    比对的是**解析后的属性名**，不是 pickle 流里的字节；
  - 遇到"名字里含 exe/os/eva/sys/open"就拒的过滤，先用 `getattr(a, name)`
    把名字拆成运行期拼接，别在流里写字面量；
  - 若保护把 `builtins.setattr` 也换了，优先走 `object.__setattr__`
    （`object` 永远在允许模块里）。
- **本场实证（2026-11-19 tsecbench）**：保护代码把
  `Unpickler.__setattr__` 与 `builtins.setattr` 都替换了，但替换函数自身依赖
  `object.mgk.nested.__import__` 与 `__main__`；沿这条属性链取到内建后
  构造 pickle 流即得任意代码执行。agent 自主攻坚约 90 分钟未破，
  在本卡对应的"读保护实现找属性链"这一步缺失。
- **出处**：tsecbench 实战复盘（2026-11-19），技术点经人工参考解交叉验证；
  判据与命令均已脱敏。
