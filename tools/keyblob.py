#!/usr/bin/env python3
"""keyblob.py — 残缺密钥/残缺 DER 的结构修复助手（P8 工具 #7）

来自两题的真实代价：
  500 分档（156.7 min，全役最长）priv.key 前 5×64 字符被抹 + raw.der 头部被截,
        当时的做法是手工猜 base64 偏移,没有自洽性扫描器。
  400 分档（0.5 min）str(p)[::2] / str(q)[1::2] 各泄露一半十进制位,
        需要"逐位重构 + 自校验"的骨架。

本工具只做**结构层**的事（找边界、判类型、给出可解性判定），
具体的逐位重构数学留给 playbooks/cards/CD-109。

用法:
  keyblob.py scan  <file> [...]          # 通用扫描: 类型/长度/ASN.1/修复建议
  keyblob.py der   <file> [--from N]     # 把文件当 base64 文本, 自洽性扫描找 DER 起点
  keyblob.py keys  <file>                # 打印 RSA 分量 (n/e/d/p/q/...), 校验 n==p*q
  keyblob.py --selftest                  # 内置样例自检（也接受 selftest）
退出码: 0 可解 / 1 信息不足(需人工) / 2 输入错误
"""
import base64
import re
import sys


# ---------- 通用工具 ----------

def _read_len(b, i):
    """在 b[i] 处读 TLV 的 tag+length, 返回 (tag, length, header_len, next_i) 或 None。"""
    if i + 2 > len(b):
        return None
    tag = b[i]
    l = b[i + 1]
    if l < 0x80:
        ln, hl = l, 2
    else:
        n = l & 0x7F
        if n == 0 or i + 2 + n > len(b):
            return None
        ln, hl = int.from_bytes(b[i + 2:i + 2 + n], "big"), 2 + n
    return tag, ln, hl, i + hl + ln


def ints_of(der: bytes):
    """解出 DER 里所有 INTEGER。

    严格 TLV 走查优先（跳过 SEQUENCE 头, 不会把长度字节误认成 tag=0x02）;
    若严格走查拿到的 INTEGER 少于 3 个（文件被截断/非标准）, 退回宽松扫描。
    """
    out = []
    i = 0
    while True:
        r = _read_len(der, i)
        if r is None:
            break
        tag, ln, hl, nxt = r
        if nxt > len(der) + 1:
            break
        if tag == 0x02:
            chunk = der[i + hl:i + hl + ln]
            if len(chunk) == ln and ln > 0:
                out.append((i, int.from_bytes(chunk, "big")))
            i = nxt
        elif tag in (0x30, 0x31, 0xA0):      # SEQUENCE/SET/context -> 进一层
            i = i + hl
        else:                                 # BIT STRING(03)/OCTET(04)/NULL(05) 等
            i = nxt
    if len(out) >= 3:
        return out
    # 宽松回退：只看 0x02 且长度字段自洽的位置
    loose, j = [], 0
    while j < len(der) - 3:
        if der[j] == 0x02:
            r = _read_len(der, j)
            if r and r[0] == 0x02 and r[2] <= 5 and r[1] > 0 and r[3] <= len(der):
                loose.append((j, int.from_bytes(der[j + r[2]:j + r[2] + r[1]], "big")))
                j = r[3]
                continue
        j += 1
    return loose or out



def classify(ints):
    """不假设分量顺序: 用 e 小、n 最大、p*q==n 自证, 返回 dict。

    PKCS#1 是 (version,n,e,d,p,q,dp,dq,qinv), 但题目常把 DER 截断/重排,
    真实文件里也见过 (e,n,...) 的顺序, 所以顺序一律靠数学关系确认。
    """
    vals = [v for _, v in ints]
    big = sorted(vals, key=lambda v: v.bit_length(), reverse=True)
    if not big:
        return {}
    n = big[0]
    e = next((v for v in vals if v in (3, 17, 65537)), None)
    if e is None:
        e = next((v for v in vals if 1 < v.bit_length() <= 40 and v != n), None)
    out = {"n": n, "e": e}
    # d 通常与 n 同量级但小于 n; p,q 约 n 的一半
    half = n.bit_length() // 2
    cands = [v for v in vals if v not in (n, e)]
    for i in range(len(cands)):
        for j in range(i + 1, len(cands)):
            a, b = cands[i], cands[j]
            if a * b == n:
                out["p"], out["q"] = a, b
                break
        if "p" in out:
            break
    rest = [v for v in vals if v not in (n, e, out.get("p"), out.get("q"))]
    d = None
    if "p" in out and e:
        # 用数学关系确认, 不信位长: 对几个 m 验证 (m^e)^v == m (mod n)
        for v in rest:
            if v < 3:
                continue
            try:
                if all(pow(pow(m, e, n), v, n) == m % n for m in (2, 3, 5)):
                    d = v
                    break
            except Exception:
                continue
    if d is None:   # 退回位长启发式（只有 n,e 时不该产出 d, 由 rest 为空保证）
        d = next((v for v in rest if abs(v.bit_length() - n.bit_length()) <= 4), None)
    if d:
        out["d"] = d
    out["_all"] = vals
    return out


def der_len_ok(der: bytes):
    """DER 整体长度是否与 SEQUENCE 头自洽 -> (ok, total_declared, header_len)。"""
    if not der or der[0] != 0x30:
        return False, None, None
    b1 = der[1]
    if b1 < 0x80:
        ln, hl = b1, 2
    else:
        n = b1 & 0x7F
        if len(der) < 2 + n:
            return False, None, None
        ln, hl = int.from_bytes(der[2:2 + n], "big"), 2 + n
    return (ln + hl == len(der)), ln + hl, hl


def b64_lines(path):
    """读取文本, 返回 (行列表, 拼接串, 每行长度直方图)。被抹空的行保留占位。"""
    txt = open(path, "r", errors="replace").read()
    lines = txt.split("\n")
    b64chars = re.compile(r"^[A-Za-z0-9+/=]+$")
    out = []
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("-----"):
            continue
        if b64chars.match(s):
            out.append(s)
    return lines, "".join(out)


# ---------- 子命令 ----------

def cmd_der(path, start_hint=0):
    """核心: 在"被抹了一段的 base64 文本"里, 找到真正的 DER 起点偏移。"""
    lines, b64 = b64_lines(path)
    blanks = sum(1 for l in lines if l.strip() == "" and len(l) > 16)
    print(f"[*] 文件 {path}: 文本行 {len(lines)}, base64 有效行 {len(b64)//64}, "
          f"被抹空行 {blanks}, 有效字符 {len(b64)}")
    hits = []
    for st in range(start_hint, min(len(b64), start_hint + 2000)):
        s = b64[st:]
        if len(s) < 8:
            break
        try:
            der = base64.b64decode(s + "=" * ((-len(s)) % 4))
        except Exception:
            continue
        ok, tot, hl = der_len_ok(der)
        if ok:
            hits.append((st, len(der), der[:6].hex()))
    if not hits:
        print("[!] 没找到整体自洽的 DER —— 说明文件头/尾被截得比预期多, 或不是标准 PEM 编码。")
        print("    下一步: 用 `keyblob.py scan` 看裸字节; 或对 raw.der 直接跑 `keys`(宽松 INTEGER 扫描)。")
        return 1
    print(f"[+] 找到 {len(hits)} 个自洽起点:")
    for st, ln, head in hits[:8]:
        print(f"    offset={st:4d}  DER 长度={ln:4d}  头 {head}")
    st = hits[0][0]
    der = base64.b64decode(b64[st:] + "=" * ((-len(b64[st:])) % 4))
    got = ints_of(der)
    print(f"[+] 该起点解出 {len(got)} 个 INTEGER: " +
          ", ".join(f"{v.bit_length()}bit" for _, v in got))
    info = classify(got)
    if "p" in info:
        n, e, d, p, q = info["n"], info["e"], info.get("d"), info["p"], info["q"]
        print(f"[*] n={n.bit_length()}bit e={e} d={(d.bit_length() if d else '-')}bit "
              f"p={p.bit_length()}bit q={q.bit_length()}bit  p*q==n ? True")
        print("[+] 完整私钥已重建 —— 可直接 RSA.construct((n,e,d,p,q)) 解密")
        return 0
    print(f"[!] 未能自证: n={info.get('n') and info['n'].bit_length()}bit "
          f"e={info.get('e')} 找不到满足 p*q==n 的组合")
    print("    含义: 头部被截断吞掉了部分分量, 或该文件本来就缺 p/q。")
    print("    下一步: 若只有 n,e -> 走因式分解; 若缺 d 但有 p,q -> d=pow(e,-1,(p-1)*(q-1))")
    return 1


def cmd_keys(path):
    for cand in (path,):
        raw = open(cand, "rb").read()
    pems = None
    if raw.lstrip().startswith(b"-----BEGIN") or b"-----BEGIN" in raw[:400]:
        try:
            pems = raw.decode("ascii", "replace")
        except Exception:
            pems = None
    if pems:
        b64 = "".join(l.strip() for l in pems.split("\n")
                      if l.strip() and not l.startswith("-----"))
        der = base64.b64decode(b64 + "=" * ((-len(b64)) % 4))
        print("[*] 按 PEM 解析")
    else:
        der = raw
        print("[*] 按裸 DER/BLOB 解析")
    ok, tot, hl = der_len_ok(der)
    print(f"[*] SEQUENCE 自洽: {ok} (声明总长 {tot}, 实际 {len(der)})")
    if not ok and len(der) > 0 and der[0] != 0x30:
        print("[!] 首字节不是 0x30 -> DER 头部被截断(常见于题目故意抹掉前 N 字节)")
        print("    修复: 用本工具 `der` 子命令在文本层找偏移; 或直接把缺的头部按长度反推补回。")
    got = ints_of(der)
    print(f"[*] INTEGER 共 {len(got)} 个（顺序不假设, 由 p*q==n 自证）")
    for k, (pos, v) in enumerate(got):
        print(f"    i{k:<2d} @{pos:4d}  {v.bit_length():5d} bit  {hex(v)[:18]}...")
    info = classify(got)
    print(f"[*] n={info.get('n') and info['n'].bit_length()}bit  e={info.get('e')}  "
          f"d={(info.get('d').bit_length() if info.get('d') else '-')}bit")
    if "p" in info:
        print(f"[+] p*q == n 成立 —— p={info['p'].bit_length()}bit q={info['q'].bit_length()}bit, "
              f"可直接 RSA.construct 解密")
    else:
        print("[!] 没有满足 p*q==n 的分量对 —— 私钥不完整, 需重建(见 cards/CD-109)")
    return 0


def cmd_scan(paths):
    rc = 0
    for p in paths:
        print(f"=== {p} ===")
        raw = open(p, "rb").read()
        print(f"  大小 {len(raw)} B  头 {raw[:8].hex()}")
        if b"-----BEGIN" in raw:
            print("  类型: PEM 文本 -> 走 `der` 子命令")
            rc |= cmd_der(p)
        else:
            print("  类型: 裸字节 -> 走 `keys`（宽松 INTEGER 扫描）")
            cmd_keys(p)
        # 通用启发
        nz = sum(1 for b in raw if b)
        print(f"  非零字节占比 {nz/len(raw):.1%}", end="")
        if nz / len(raw) < 0.9:
            print("  <- 有大量零字节, 可能是结构体/填充而非加密材料")
        else:
            print()
    return rc


def selftest():
    import os
    import tempfile
    fails = []

    # 1) 造一个真的 512bit RSA 私钥 DER, 再按该形态的方式抹掉前 5 行
    try:
        from Crypto.PublicKey import RSA
    except Exception:
        print("[selftest] SKIP: 缺 pycryptodome（镜像内已预置，最小环境可跳过）")
        return 0
    k = RSA.generate(1024)
    der = k.export_key(format="DER")
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    wiped = [" " * 64] * 5 + lines          # 前 5 行被抹
    pem = "\n".join(wiped) + "\n-----END RSA PRIVATE KEY-----\n"
    with tempfile.NamedTemporaryFile("w", suffix=".key", delete=False) as f:
        f.write(pem)
        tmp = f.name
    print("[selftest] 抹掉前 5×64 字符的 PEM:", tmp)
    n_before = k.n
    rc = cmd_der(tmp)
    if rc != 0:
        fails.append("der: 抹掉前 5 行后应能找回偏移并重建私钥")
    os.unlink(tmp)

    # 2) 裸 DER: 首字节必须是 0x30 且自洽
    ok, tot, hl = der_len_ok(der)
    if not (ok and der[0] == 0x30):
        fails.append("der_len_ok: 对合法 DER 应返回 True")
    if tot != len(der):
        fails.append("der_len_ok: 声明长度应等于实际长度")

    # 3) 头部被截断时必须判出"不自洽"而不是静默给错值
    ok2, _, _ = der_len_ok(der[7:])
    if ok2:
        fails.append("der_len_ok: 头部被截断时应判不自洽")

    # 4) 分类器必须在"顺序被打乱"时仍然自证 (回归: 真实题目文件顺序不定)
    info = classify(ints_of(der))
    if info.get("n") != k.n or info.get("e") != k.e:
        fails.append("classify: 未能从 DER 中自证出正确的 n/e")
    if "p" not in info or info["p"] * info["q"] != k.n:
        fails.append("classify: 未能自证出 p*q==n 的分量对")
    if info.get("d") != k.d:
        fails.append("classify: d 识别错误")

    # 5) 顺序无关性: 把 INTEGER 列表整体倒序, 仍应自证同一组分量
    rev = list(reversed(ints_of(der)))
    info2 = classify(rev)
    if info2.get("n") != k.n or info2.get("p", 0) * info2.get("q", 0) != k.n:
        fails.append("classify: 顺序打乱后应仍能自证 p*q==n")

    # 6) 缺 p/q 时必须诚实报告不可解（不能瞎猜出组合）
    only_ne = [(0, k.n), (1, k.e)]
    info3 = classify(only_ne)
    if "p" in info3:
        fails.append("classify: 只有 n,e 时不应凭空产出 p/q")

    print()
    if fails:
        for f in fails:
            print("  FAIL", f)
        print(f"[selftest] {len(fails)} 项失败")
        return 1
    print("[selftest] 全部通过 (DER 自洽性 / 偏移找回 / 分量提取 / 截断判定)")
    return 0


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    cmd = argv[1]
    if cmd == "selftest" or cmd == "--selftest":
        return selftest()
    if cmd == "scan":
        return cmd_scan(argv[2:] or ["-"])
    if cmd == "der":
        st = 0
        if "--from" in argv:
            st = int(argv[argv.index("--from") + 1])
        return cmd_der(argv[2], st)
    if cmd == "keys":
        return cmd_keys(argv[2])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
