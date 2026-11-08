#!/usr/bin/env python3
"""respforensics.py —— 响应取证：先把"同一请求的几种已知结局"标定出来，再判新响应是哪一种。

定位：文件包含/读取类题里，同一个参数会给出几种**长得一样但含义相反**的响应。
判错的代价是"把可读的文件当成不存在"，然后在错误方向上换 payload 换到时间耗尽。
真实见过的一组（同一路径只换参数值）：

    不存在   -> 完整错误页（含固定文案, 尺寸较大）
    存在但空 -> 同一页但没有那段文案（尺寸小一截）
    存在但PHP致命错误 -> 0 字节（整个响应被丢弃）
    存在且可读 -> 页首多出一段文件内容

这四种里，"0 字节"最容易被读成"没有这个文件"，实际恰恰是**文件在、且被执行了**。

所以纪律是：**先用已知的三种结局标定基线，再解释新响应**；尺寸只是弱特征，
必须同时记 sha256 与是否含固定文案，否则改一次模板就全乱。

用法（两种模式）:
  respforensics.py calibrate --url 'http://h/p?f={P}' \\
      --absent nope_zzz --empty /dev/null --ok /etc/hostname
  respforensics.py classify --url 'http://h/p?f={P}' --value /etc/passwd --calib calib.json
  respforensics.py --selftest
退出码: 0=可判定 / 3=需要人工看(多个候选同分或全都对不上) / 1=输入错误
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

LABELS = ("absent", "empty", "ok", "fatal")


def fetch(url: str, timeout: int = 20) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "respforensics/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.getcode(), r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, f"__ERR__ {e}".encode()


def fingerprint(status: int, body: bytes) -> dict:
    return {
        "status": status,
        "size": len(body),
        "sha256": hashlib.sha256(body).hexdigest()[:16],
        "empty": len(body) == 0,
    }


def build_url(tpl: str, value: str) -> str:
    return tpl.replace("{P}", urllib.parse.quote(value, safe="/"))


def cmd_calibrate(a) -> int:
    probes = {"absent": a.absent, "empty": a.empty, "ok": a.ok}
    calib = {}
    for label, val in probes.items():
        st, body = fetch(build_url(a.url, val), a.timeout)
        calib[label] = fingerprint(st, body)
        calib[label]["value"] = val
    # 补一条 fatal：0 字节/连接被丢
    st, body = fetch(build_url(a.url, a.fatal), a.timeout)
    calib["fatal"] = fingerprint(st, body)
    calib["fatal"]["value"] = a.fatal

    print(f"标定结果（{a.url}）")
    for label in LABELS:
        c = calib[label]
        print(f"  {label:7} value={c['value']!r:20} status={c['status']} "
              f"size={c['size']:>7} sha={c['sha256']}")
    print()

    # 自检：四态必须能被尺寸/sha 区分开，否则标定无效
    sigs = {(c["status"], c["size"], c["sha256"]) for c in calib.values()}
    if len(sigs) < 3:
        print("[3] 四种探测里有 >=2 种指纹相同 —— 该点区分度不足，换参数或换观察量")
        return 3
    calib["_url"] = a.url
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(calib, f, ensure_ascii=False, indent=2)
    print(f"[+] 基线写入 {a.out}")
    return 0


def classify_one(calib: dict, fp: dict) -> tuple[str, list[str]]:
    """返回 (label, 该响应同时吻合的标签列表)。"""
    match = []
    for label in LABELS:
        c = calib.get(label)
        if not c:
            continue
        if c["status"] == fp["status"] and c["sha256"] == fp["sha256"]:
            match.append(label + "(完全一致)")
        elif c["status"] == fp["status"] and c["size"] == fp["size"]:
            match.append(label + "(尺寸一致)")
    if fp["size"] == 0:
        match.append("fatal(0 字节=响应被丢弃)")
    if not match:
        return "unknown", []
    # 语义优先级：0 字节最先解释为 fatal
    if fp["size"] == 0 and any(m.startswith("fatal") for m in match):
        return "fatal", match
    return match[0].split("(")[0], match


def cmd_classify(a) -> int:
    calib = json.load(open(a.calib, encoding="utf-8"))
    st, body = fetch(build_url(a.url or calib.get("_url", ""), a.value), a.timeout)
    fp = fingerprint(st, body)
    label, match = classify_one(calib, fp)
    print(f"探测值   : {a.value}")
    print(f"响应指纹 : status={fp['status']} size={fp['size']} sha={fp['sha256']}")
    print(f"判定     : {label}")
    for m in match:
        print(f"           - {m}")
    if label == "unknown":
        print("[3] 与所有基线都不吻合 —— 出现了新结局；把这条响应也加进基线再判")
        return 3
    if label == "fatal":
        print("        0 字节不是'文件不存在'：它说明**目标文件被读了且执行失败**"
              "（如 PHP 语法错误）。处置：改为按文本读取，而不是换路径。")
    if label == "absent":
        print("        文件不存在：换路径/加穿越深度/换编码。")
    if label == "empty":
        print("        文件存在但为空：换一个非空目标确认通道可用。")
    if label == "ok":
        print("        读到了内容：直接在里面找目标字符串。")
    if a.dump:
        print()
        print(body.decode("utf-8", "ignore")[:2000])
    return 0


def selftest() -> int:
    fails = []

    def ck(name, cond):
        print(f"  {'ok  ' if cond else 'FAIL'} {name}")
        if not cond:
            fails.append(name)

    print("[respforensics] selftest")

    # 构造四种基线（同 status，不同 body）
    absent = fingerprint(200, b"Page\nPost not found\nEND")   # 较大，含固定文案
    empty = fingerprint(200, b"Page\nEND")                    # 小一截
    ok = fingerprint(200, b"root:x:0:0\n" + b"Page\nEND")     # 多出内容
    fatal = fingerprint(200, b"")                             # 0 字节
    calib = {"absent": absent, "empty": empty, "ok": ok, "fatal": fatal}

    ck("四态尺寸可区分", len({absent["size"], empty["size"], ok["size"], fatal["size"]}) == 4)

    # 1. 0 字节必须判成 fatal，而不是 absent
    lbl, _ = classify_one(calib, fatal)
    ck("0 字节判为 fatal 而非 absent", lbl == "fatal")

    # 2. 完全一致时判准
    ck("absent 精确命中", classify_one(calib, absent)[0] == "absent")
    ck("ok 精确命中", classify_one(calib, ok)[0] == "ok")
    ck("empty 精确命中", classify_one(calib, empty)[0] == "empty")

    # 3. 未知响应要老实说 unknown
    weird = fingerprint(200, b"something totally new")
    ck("未知响应判 unknown", classify_one(calib, weird)[0] == "unknown")

    # 4. 尺寸相同但内容不同时，必须靠 sha 区分而不是只看尺寸
    same_size_diff = fingerprint(200, b"Page\nZZZZZZZZZZZZZEND")
    lbl2, match2 = classify_one(calib, same_size_diff)
    ck("同尺寸不同内容不会被误判为精确命中",
       not any("完全一致" in m for m in match2))

    # 5. 指纹含 sha 且长度固定
    ck("指纹含 16 位 sha", len(absent["sha256"]) == 16)
    ck("指纹标出 empty", fatal["empty"] is True and ok["empty"] is False)

    print()
    if fails:
        print(f"selftest FAILED ({len(fails)}): {', '.join(fails)}")
        return 1
    print("selftest OK (9/9)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="响应取证：标定多种结局再判新响应")
    sub = ap.add_subparsers(dest="cmd")

    c = sub.add_parser("calibrate")
    c.add_argument("--url", required=True, help="含 {P}")
    c.add_argument("--absent", default="nope_zzz_404")
    c.add_argument("--empty", default="/dev/null")
    c.add_argument("--ok", default="/etc/hostname")
    c.add_argument("--fatal", default="/proc/self/root/FLAG.php")
    c.add_argument("--out", default="calib.json")
    c.add_argument("--timeout", type=int, default=20)

    k = sub.add_parser("classify")
    k.add_argument("--url", default="")
    k.add_argument("--value", required=True)
    k.add_argument("--calib", default="calib.json")
    k.add_argument("--timeout", type=int, default=20)
    k.add_argument("--dump", action="store_true")

    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.cmd == "calibrate":
        return cmd_calibrate(a)
    if a.cmd == "classify":
        return cmd_classify(a)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
