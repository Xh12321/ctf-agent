# CD-118 受限 Unpickler：它只禁了前缀，没禁"谁"

- **触发指纹**：自定义 `find_class` 里 `if mod.startswith('builtins.')`、
  `if mod == 'random'` 之类**前缀/等值黑名单**，而 `app.__main__` 在白名单内。
- **30 秒判决**：把 `find_class` 的黑名单条件抄出来，逐条问"有没有另一个对象能到达同一个函数"。
- **破局动作**：
  1. 白名单模块里的**任意类** ⇒ `__init__.__globals__` ⇒ `__builtins__`；
  2. `__builtins__` 里可能有 `eval`，也可能没有 → 退一步
     `__globals__['__builtins__'].__class__.__getitem__`（g-10 实际路径）或
     `__subclasses__` 找 `_io.FileIO`；
  3. 直接 `REDUCE` 调用，把构造好的 tuple 当参数。
- **反例/坑**：别指望 `os.system`（几乎必被禁）；目标是**读文件**而不是执行系统命令，
  用 `open(...).read()` 就够。
- **出处**：g-10（400，3.0 min）、g-02（700，69.5 min，靠官方 payload 才解）。
