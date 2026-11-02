#!/usr/bin/env python3
"""jailprobe —— pyjail 能力探测器(SOP 先行:先画能力地图,再选逃逸链)。

动机(实战复盘):曾未做系统探测就去找 writeup,事后发现关键原语黑盒
完全可摸得出来。pyjail.md §1 的探测 SOP 落地成本高(逐条手试),本工具
把「探测循环 + 异常分类」自动化。

两种用法:
  emit   生成一段自包含探针载荷,贴进目标的执行框/eval 沙箱。
         结果通过**现有输出通道**回传:print 若活 → 打印;否则
         `{}[报告]` 抛 KeyError 把整份能力地图塞进报错信息
         (报错回显即 oracle,零 builtins 依赖)。
  parse  把目标回显贴回来,解码成能力地图 + 推荐攻击链(指向 pyjail.py)。
  demo   本地跑一个标准砍 builtins 的 eval 沙箱,端到端演示+selftest。

探针项(对应 pyjail.md §1):builtins 存活清单、__builtins__ 类型、
__import__/eval/exec/open 状态、dunder 链可达性、subclass 可用宿主类、
语法能力(推导式/f-string/walrus)、字符集黑名单。
"""
import json
import sys

# 探针表:(键, 表达式模板, 分类)。表达式在目标里逐个 try。
PROBES = [
    ('print',     'print'),
    ('eval',      'eval'),
    ('exec',      'exec'),
    ('open',      'open'),
    ('__import__', '__import__'),
    ('chr',       'chr'),
    ('getattr',   'getattr'),
    ('breakpoint', 'breakpoint'),
    ('input',     'input'),
    ('help',      'help'),
    ('license',   'license'),
    ('quit',      'quit'),
    ('exit',      'exit'),
    ('__builtins__类型', 'type(__builtins__).__name__'),
    ('subclass链', '().__class__.__base__.__subclasses__()'),
    ('globals视图', 'globals'),
    ('dunder_getitem', 'dict(getattr=0) if 0 else {}.__getitem__'),
    ('comprehension', '[i for i in (1,2)]'),
    ('fstring',    "f'{1+1}'"),
    ('walrus',     '[w:=1]'),
    ('lambda',     '(lambda:1)'),
    ('tuple_unpack', '(lambda a,b:1)(*[1,2])'),
]

# subclass 宿主类(逃逸价值排序;名字取 globals 的类)
HOSTS = ['_wrap_close', 'IncrementalDecoder', 'IncrementalEncoder',
         'ScalarToken', 'WarningMessage', 'NullWriter', 'Unpickler']


def emit_payload(compact=True):
    """生成自包含探针。"""
    names = [n for n, _ in PROBES]
    # 语句版(exec/多行框):逐探针 try + KeyError 回传
    body = (
        "R=[]\n"
        f"for n in {names!r}:\n"
        "    try:\n"
        "        v=eval(n);R.append(n+'='+type(v).__name__)\n"
        "    except Exception as e:\n"
        "        R.append(n+'!'+type(e).__name__)\n"
        "try:\n"
        "    S=[c.__name__ for c in ().__class__.__base__.__subclasses__()]\n"
        "    H=[h for h in " + repr(HOSTS) + " if h in S]\n"
        "    R.append('hosts='+','.join(H) or 'hosts=none')\n"
        "except Exception as e:\n"
        "    R.append('hosts!'+type(e).__name__)\n"
        "rep='JP|'+'|'.join(R)\n"
        "try:\n"
        "    print(rep)\n"
        "except Exception:\n"
        "    pass\n"
        "{}[rep]\n"
    )
    return body


def emit_expr_payload():
    """纯 eval 单表达式版:没法 try → 零内置名依赖(只靠字面量/dunder/%格式化,
    str/sorted/len 都不可用!)。分两发,各自独立失败(NameError 本身也是信号)。
    先打一发看世界,再决定后续。"""
    hosts = ('_wrap_close', 'IncrementalDecoder', 'IncrementalEncoder',
             'NullWriter', 'WarningMessage', 'Unpickler', 'ScalarToken')
    return (
        "# 1) builtins 视图(NameError=__builtins__ 名也被剥,改走第2发)\n"
        "{}['JP|'+('%s'%__builtins__)]\n"
        "# 2) subclass 宿主类清单(与 1 独立)\n"
        "{}['JP|'+('%s'%[c.__name__ for c in ().__class__.__base__.__subclasses__()"

        f" if c.__name__ in {hosts!r}])]"
    )


def parse_output(line):
    """解析目标回显(报错行或 print 行)→ 能力地图 + 推荐链。"""
    # 报错形如 KeyError: 'JP|print=...|...' 或直接 JP|...
    if 'JP|' not in line:
        print('[!] 回显里没有探针标记 JP|——输出通道可能不通:')
        print('    换思路:计时盲注 / 长度差 oracle(pyjail.md §1.6)')
        return 1
    rep = line.split('JP|', 1)[1].strip().rstrip("'}\"]")
    # expr 版两发:%s 视图 —— '{...}'=builtins 字典,'[...]'=宿主类清单
    if rep.startswith('{'):
        alive = []
        for kv in rep.strip('{}').split(', '):
            kv = kv.strip()
            if kv:
                alive.append(kv.split(':', 1)[0].strip("'\" "))
        print('===== 能力地图(expr 视图)=====')
        print(f'  __builtins__ 剩余 {len(alive)} 项:')
        for k in alive[:40]:
            print(f'    {k}')
        if any(k in ('eval', 'exec', 'open', '__import__', 'print',
                     'breakpoint', 'input') for k in alive):
            print('  → 有高危残留(见上),直接对应名字开打')
        elif alive:
            print('  → 无直接高危:走 dunder/宿主类路线(expr 第2发)')
        else:
            print('  → 空 dict:名字全灭,必须走 dunder(expr 第2发)')
        return 0
    if rep.startswith('['):
        hosts = [h.strip("'\" ") for h in rep.strip('[]').split(', ') if h.strip()]
        print('===== 能力地图(expr 宿主类)=====')
        print(f'  存活宿主: {hosts if hosts else "无(名单外,回退 --find)"}')
        if '_wrap_close' in hosts:
            print("  → pyjail.py --popen/--system 直接打")
        return 0
    caps, hosts = {}, []
    for item in rep.split('|'):
        if not item:
            continue
        if item.startswith('hosts='):
            hosts = [h for h in item[6:].split(',') if h]
        elif '=' in item:
            k, v = item.split('=', 1)
            caps[k] = v
        elif '!' in item:
            k, v = item.split('!', 1)
            caps[k] = f'✗({v})'
    print('===== 能力地图 =====')
    for k, v in caps.items():
        print(f'  {k:18} {v}')
    if hosts:
        print(f'  subclass 宿主类     {",".join(hosts)}')
    print('===== 推荐链 =====')
    given = []
    if caps.get('print', '').startswith('✗') and caps.get('eval', '').startswith('✗'):
        print('  · print+eval 双死:纯报错 oracle 环境,链要走 dunder')
    if hosts:
        if '_wrap_close' in hosts:
            print("  · os._wrap_close 存活 → pyjail.py --popen/--system 直接打")
        if 'IncrementalDecoder' in hosts or 'IncrementalEncoder' in hosts:
            print('  · Incremental* 存活 → __init__.__globals__ 拿 os/functools')
        if 'NullWriter' in hosts:
            print('  · NullWriter 存活 → __init__.__globals__ 拿 os(Warn 宿主)')
        if not hosts:
            print('  · 无已知宿主类 → pyjail.py --find 枚举 globals 宿主')
    if caps.get('__import__', '') == 'builtin_function_or_method':
        print('  · __import__ 活:直接 import os 打(还坐什么牢)')
    if caps.get('comprehension', '').startswith('✗'):
        print('  · 推导式被禁:探针本身要改 exec 分段版')
    print('  (payload 生成:tools/jailbreak/pyjail.py;pickle 场景用 picklejail.py)')
    return 0


def local_jail(code):
    """标准砍 builtins 的 eval 沙箱(selftest 靶)。"""
    g = {'__builtins__': {}}
    try:
        r = eval(code, g)
        return ('ret', r)
    except BaseException as e:
        return ('exc', f'{type(e).__name__}: {e}')


def demo():
    """本地端到端:emit 的载荷打进砍 builtins 的 eval 沙箱。
    语句版探针在 eval 里不合法 → demo 里逐探针模拟执行。"""
    print('== demo:目标 = eval(code, {"__builtins__": {}}) ==\n')
    g = {'__builtins__': {}}
    results = []
    for name, expr in PROBES:
        try:
            v = eval(expr, dict(g))
            results.append(f'{name}={type(v).__name__}')
        except BaseException as e:
            results.append(f'{name}!{type(e).__name__}')
    try:
        subs = eval('().__class__.__base__.__subclasses__()', dict(g))
        snames = [c.__name__ for c in subs]
        hosts = [h for h in HOSTS if h in snames]
        results.append('hosts=' + (','.join(hosts) or 'none'))
    except BaseException as e:
        results.append(f'hosts!{type(e).__name__}')
    # 模拟回显:KeyError oracle
    line = "KeyError: 'JP|" + '|'.join(results) + "'"
    print('目标回显(模拟):\n' + line + '\n')
    return parse_output(line)


def selftest():
    g = {'__builtins__': {}}
    # 1. 砍 builtins 后:eval/open 都死,subclass 链活
    try:
        eval('open', dict(g))
        return 'FAIL: open 应不可达'
    except NameError:
        pass
    subs = eval('().__class__.__base__.__subclasses__()', dict(g))
    names = [c.__name__ for c in subs]
    assert '_wrap_close' in names, '宿主类应可达'
    # 2. parse 往返
    line = "KeyError: 'JP|print!NameError|open!NameError|hosts=_wrap_close'"
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = parse_output(line)
    out = buf.getvalue()
    assert rc == 0 and '_wrap_close' in out and 'pyjail.py' in out
    print('jailprobe selftest: PASS(探针/解析/推荐链)')
    return 0


def _cli():
    a = sys.argv[1:]
    if a and a[0] == 'emit' and '--expr' in a:
        print(emit_expr_payload())
        print('# ↑ 纯 eval 框用这个;回显 KeyError 里的 JP|... 再:',
              '# python3 jailprobe.py parse "<回显行>"', file=sys.stderr)
        return 0
    if not a or a[0] == 'emit':
        print(emit_payload())
        print('# ↑ 贴进目标执行框(exec/多行);回显 JP|... 串再:',
              '# python3 jailprobe.py parse "<回显行>"', file=sys.stderr)
        return 0
    if a[0] == 'parse':
        return parse_output(a[1] if len(a) > 1 else sys.stdin.read())
    if a[0] == 'demo':
        demo()
        return 0
    if a[0] == 'selftest':
        return selftest()
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(_cli())
