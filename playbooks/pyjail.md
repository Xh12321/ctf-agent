# Pyjail Playbook —— 能力探测先行,逃逸原语枚举

> 来源:实战复盘。教训:曾未做系统探测就直接找 writeup——事后发现
> 关键原语(NEXT_BUFFER/preamble 类)黑盒完全可摸出来。

## 1. 能力探测(30 分钟内完成,产出"能力地图")
对目标逐项探测并记录(错误消息的差异本身就是 oracle):
1. **入口语义**:eval/exec/input 行数、过滤器的作用域(只管第一行?
  只管字面量?)、编译期 vs 运行期过滤;
2. **可用 opcode/语法**(pickle 场景):逐 opcode 发探针,记录接受/拒绝;
3. **名字可达性**:builtins 存活清单、`__builtins__` 是模块还是 dict、
   模块导入白名单、`__import__` 状态;
4. **属性链**:`__class__`/`__bases__`/`__subclasses__`/`__globals__`/
   `__code__`/`__closure__` 逐级试探;
5. **缓冲区/前导原语**:preamble、NEXT_BUFFER、READONLY_BUFFER 类
   (pickle 协议层)、输入预读缓冲复用;
6. **旁路通道**:报错回显(名字错误带内容?)、计时(盲注)、
   输出长度。

探测脚本模式:一个 for 循环 + 异常分类打印,**禁止逐条手试**。

## 2. 逃逸原语枚举(按能力地图选)
- builtins 残留 → 直接 `exec`/`eval`/`open` 或 `breakpoint`;
- `__subclasses__` 存活 → 找 file loader/warning/IncrementalDecoder
  等带文件或 exec 能力的类;
- 字符受限 → f-string/chr/bytes 拼接、`str.upper` 变形、
  Unicode 同形异码点;
- walrus/推导式可用 → 计时 oracle(盲注场景);
- pickle 协议层 → GLOBAL 的 `__dict__`/SETITEM 别名注入、
  find_class 白名单绕过(前缀无点、模块别名);
- 双层 eval 场景 → 外层过滤内层执行,生成器表达式递归。

## 3. 纪律
- 探测完先写"能力地图"进 facts.py,再设计链;
- 每条链本地 `tools/picklejail.py`/沙箱先验证 pickle 语法与 opcode;
- 卡住 → 过一遍 `playbooks/README.md` 强制三问,再考虑搜原题
  (retro 标 searched=yes,并记录"哪个原语没探测到")。
