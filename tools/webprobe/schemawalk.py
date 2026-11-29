#!/usr/bin/env python3
"""schemawalk —— 错误信息驱动的结构还原：把「报错」当 schema 文档，逐字段推进。

【触发条件（只看观察到的形状）】
  · 提交一个结构化的 body（JSON / XML / 序列化表单 / 自定义分隔串）后，
    **服务端把缺什么、错什么直接写在响应里**：
      "missing CompressedWebPart" / "field X is required"
      "failed to decompress" / "unexpected type for Y" / "unknown property Z"
      "Malformed web part: ..." / "invalid value for 'p'"
  · 改一个字段就能让报错前进一步（报错文案会变），说明服务端在逐层校验；
  · 典型场景：Web Part 导入（DWP）、SOAP/WSDL 校验、表单 schema 校验、
    反序列化错误、状态机式导入接口。

【核心判据】
  · 这类题**不能盲猜整包**：一次改多个字段就无法归因到哪一个。
    正确做法是「每次只动一个位置 → 看报错是否前进 → 记录了前进的那个改动」。
  · 报错**前进**（从"解压失败"到"缺字段 X"）才是真实进展；
    报错**停留**（还是同一条）说明这个改动无效，应回退；
    报错**倒退**（更早的错误）说明改坏了，也必须回退。
  · 每轮只允许一个变量：多变量同时改，爬到的结构不可信。

【与其它工具的分工】
  · `wizard.py`   多步**表单流程**（页面跳转、csrf、逐字段注入）
  · `blacklist.py` 过滤器**黑名单**画像（哪些 token 被拦）
  · **本工具**     单接口的**结构**还原（缺什么字段、要什么类型、嵌多深）

用法:
  # 从空 body 开始爬，服务端报错会逐步告诉你缺什么
  schemawalk.py climb --url http://h/_layouts/15/ToolPane.aspx?DisplayMode=Edit \\
      --template '<WebPart>{}</WebPart>' --field MSOTlPn_DWP

  # 已经知道大致结构，只差某几个字段
  schemawalk.py climb --url ... --seed seed.json --keys TypeName,Source,FilePath

  # 只看一次响应被判成什么（不爬）
  schemawalk.py probe --url ... --body '<WebPart></WebPart>'

退出码: 0 有进展并产出候选结构 / 3 无进展（报错不再前进）/ 1 参数错误
仅用于已授权测试。
"""
from __future__ import annotations

import argparse
import base64
import gzip
import html
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

# 报错里出现这些词，说明服务端在描述"结构不对"（而不是权限/鉴权失败）
_SCHEMA_CUES = (
    "missing", "required", "malformed", "invalid", "unexpected",
    "unknown", "unrecognized", "not allowed", "must be", "expect",
    "failed to", "cannot parse", "could not parse", "no such field",
    "缺少", "缺失", "必需", "格式错误", "无效", "不支持", "无法解析",
)

# 这些说明问题在别处（权限/路由/限流），不是结构问题
_NON_SCHEMA_CUES = (
    "unauthorized", "forbidden", "access denied", "not found",
    "too many requests", "rate limit", "无权限", "未授权", "禁止访问",
)


def looks_like_schema_error(text: str) -> bool:
    """响应体是不是在描述「结构不对」。"""
    low = (text or "").lower()
    if not low.strip():
        return False
    for cue in _NON_SCHEMA_CUES:
        if cue in low:
            return False
    return any(cue in low for cue in _SCHEMA_CUES)


def extract_error_text(body: str, status: int = 0) -> str:
    """从 JSON / HTML / 纯文本响应里抽出错误说明。"""
    raw = (body or "").strip()
    if not raw:
        return ""
    # JSON: 常见键
    if raw[:1] in "{[":
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        if obj is not None:
            found = _dig_error(obj)
            if found:
                return found
    # HTML: 去掉标签
    if "<" in raw and ">" in raw:
        text = re.sub(r"<script.*?</script>", " ", raw, flags=re.S | re.I)
        text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
        text = re.sub(r"<[^>]+>", " ", text)
        text = html.unescape(text)
        return re.sub(r"\s+", " ", text).strip()
    return re.sub(r"\s+", " ", raw).strip()


def _dig_error(obj, depth: int = 0) -> str:
    """递归找 JSON 里的错误/消息字段。"""
    if depth > 6:
        return ""
    keys = ("error", "message", "msg", "detail", "details", "reason",
            "errors", "error_message", "description", "info")
    if isinstance(obj, dict):
        for k in keys:
            if k in obj:
                v = obj[k]
                if isinstance(v, str) and v.strip():
                    return v.strip()
                nested = _dig_error(v, depth + 1)
                if nested:
                    return nested
        for v in obj.values():
            nested = _dig_error(v, depth + 1)
            if nested:
                return nested
    elif isinstance(obj, list):
        for v in obj[:8]:
            nested = _dig_error(v, depth + 1)
            if nested:
                return nested
    elif isinstance(obj, str) and obj.strip():
        return obj.strip()
    return ""


def error_signature(text: str) -> str:
    """把错误文本压成可比较的签名（去掉数字/引号内的具体值）。"""
    t = re.sub(r"\d+", "#", (text or "").lower())
    t = re.sub(r"[\"'`][^\"'`]{0,80}[\"'`]", "§", t)
    t = re.sub(r"[^a-z\u4e00-\u9fff#§ ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()[:180]


def classify_progress(prev_sig: str, cur_sig: str) -> str:
    """判断这次改动让报错前进/停留/倒退。

    没有语义模型时无法严格判"前进"，用三条可操作规则：
      FORWARD  签名变了且更长（服务端多说了点东西 = 往深处走了）
      BACKWARD 签名变了且更短（退回到更早的校验）
      STUCK    签名没变
    """
    if not prev_sig:
        return "FORWARD"
    if cur_sig == prev_sig:
        return "STUCK"
    return "FORWARD" if len(cur_sig) >= len(prev_sig) else "BACKWARD"


# ---------- 传输 ----------

def _send(url: str, field: str, value: str, *, method: str = "POST",
          headers: dict | None = None, timeout: float = 15.0) -> tuple[int, str]:
    """发一次请求，返回 (status, body)。"""
    data = urllib.parse.urlencode({field: value}).encode() if field else value.encode()
    hdrs = {"Content-Type": "application/x-www-form-urlencoded"} if field else {}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(getattr(r, "status", 200) or 200), r.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        try:
            return int(e.code), e.read(200_000).decode("utf-8", "replace")
        except Exception:
            return int(e.code), ""
    except Exception as e:
        return 0, f"__transport__: {e}"


# ---------- 候选结构生成 ----------

def candidate_variants(base_obj: dict, key: str, depth: int = 0) -> list[dict]:
    """给定已有对象和一个待补的字段名，生成若干种嵌套位置。

    真实 schema 常把字段放在不同层：顶层、包一层 wrapper、放数组里。
    这里枚举最常见的几种，让"报错前进"来选，而不是靠猜。
    """
    out: list[dict] = []
    out.append({**base_obj, key: ""})
    for wrapper in ("WebPart", "Properties", "Settings", "Config", "data", "payload"):
        out.append({**base_obj, wrapper: {key: ""}})
    if depth < 2:
        out.append({**base_obj, key: {"value": ""}})
        out.append({**base_obj, key: [""]})
    return out


def encode_variants(obj: dict) -> list[tuple[str, str]]:
    """同一个结构在不同封装下的序列化形态（服务端常只认一种）。"""
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    out = [("plain", raw)]
    try:
        gz = gzip.compress(raw.encode())
        out.append(("gzip+b64", base64.b64encode(gz).decode()))
    except Exception:
        pass
    out.append(("xml-ish", "<WebPart><CompressedWebPart>%s</CompressedWebPart></WebPart>"
                % base64.b64encode(raw.encode()).decode()))
    return out


# ---------- 主流程 ----------

def probe_once(url: str, body: str, field: str, headers: dict | None) -> dict:
    status, raw = _send(url, field, body, headers=headers)
    text = extract_error_text(raw, status)
    return {
        "status": status,
        "error": text[:400],
        "signature": error_signature(text),
        "schema_like": looks_like_schema_error(text),
        "transport_failed": raw.startswith("__transport__"),
    }


def climb(url: str, *, field: str, template: str, seed: dict | None,
          keys: list[str], headers: dict | None, max_rounds: int = 12) -> dict:
    """从空结构开始，用报错逐步推进。每轮只改一个变量。"""
    cur = dict(seed or {})
    history: list[dict] = []
    prev = probe_once(url, _render(template, cur), field, headers)
    history.append({"round": 0, "obj": dict(cur), "state": "SEED", **prev})

    if prev["transport_failed"]:
        return {"ok": False, "reason": "传输失败，目标不可达", "history": history}
    if not prev["schema_like"]:
        return {"ok": True, "reason": "响应不是结构类报错（可能已经通过，或错误在别处）",
                "history": history, "obj": cur}

    for rnd in range(1, max_rounds + 1):
        best = None
        for key in keys:
            for variant in candidate_variants(cur, key):
                for enc_name, enc_val in encode_variants(variant):
                    # 关键：外层封装也要爬。服务端常要求
                    # `<WebPart><CompressedWebPart>base64(gzip(json))</CompressedWebPart></WebPart>`，
                    # 只递裸 JSON 会一直停在"解压失败"，永远到不了字段校验。
                    # 因此对每种序列化形态再套一圈常见封装，让"报错前进"来选。
                    for wrapped_name, wrapped in _wrap_variants(enc_val):
                        body = _render(template, {"__encoded__": wrapped}) \
                            if "{__encoded__}" in template else wrapped
                        got = probe_once(url, body, field, headers)
                        if got["transport_failed"]:
                            continue
                        verdict = classify_progress(prev["signature"], got["signature"])
                        rec = {
                            "round": rnd, "key": key, "variant": variant,
                            "encoding": f"{enc_name}/{wrapped_name}", "verdict": verdict, **got,
                        }
                        history.append(rec)
                        if verdict == "FORWARD" and (
                                best is None or len(got["signature"]) > len(best["signature"])):
                            best = {**rec}
                        if not got["schema_like"]:
                            return {"ok": True, "reason": "结构类报错消失，候选可能已通过",
                                    "history": history, "obj": variant}

        if not best:
            return {"ok": False, "reason": "报错不再前进（无候选能推进）",
                    "history": history, "obj": cur}
        cur = best["variant"]
        prev = best
        # 把已确认的字段写实（非空值更容易过类型校验）
        _fill_placeholder(cur, best["key"])
    return {"ok": True, "reason": "达到轮次上限（可能有进展）",
            "history": history, "obj": cur}


def _wrap_variants(encoded: str) -> list[tuple[str, str]]:
    """给已序列化的载荷再套一层"外层封装"。

    实战（DevExpress/SharePoint Web Part 导入、SOAP、自定义导入接口）里，
    服务端往往要求载荷嵌在固定 XML 标签里；只递裸 JSON 会一直停在
    "解压失败/格式错误"，永远走不到字段级校验。这里把最常见的封装列出来，
    让"报错是否前进"来决定用哪个，而不是靠猜。
    """
    out: list[tuple[str, str]] = [("bare", encoded)]
    for tag in ("CompressedWebPart", "payload", "data", "WebPartData"):
        out.append((f"tag:{tag}", f"<{tag}>{encoded}</{tag}>"))
    out.append(("WebPart",
                f"<WebPart><CompressedWebPart>{encoded}</CompressedWebPart></WebPart>"))
    return out


def _fill_placeholder(obj: dict, key: str) -> None:
    """把占位空串换成合理默认值（尽量不触发"类型不对"）。"""
    def walk(node):
        if isinstance(node, dict):
            for k, v in list(node.items()):
                if k == key and v == "":
                    node[k] = "test"
                else:
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(obj)


def _render(template: str, obj: dict) -> str:
    if "{__encoded__}" in template:
        return template.replace("{__encoded__}", obj.get("__encoded__", ""))
    try:
        inner = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    except Exception:
        inner = "{}"
    return template.replace("{}", inner)


def _selftest() -> int:
    """自检：错误抽取/签名/进度判定/编码变体，全部用离线样例。"""
    fails = 0

    def chk(name, cond):
        nonlocal fails
        print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
        if not cond:
            fails += 1

    # 1) JSON 错误抽取
    j = json.dumps({"ok": False, "error": "Malformed web part: missing CompressedWebPart"})
    chk("JSON error 抽取", "missing CompressedWebPart" in extract_error_text(j))
    chk("JSON 判定为结构错误", looks_like_schema_error(extract_error_text(j)))

    # 2) HTML 错误抽取
    h = "<html><body><h1>Error</h1><p>Web part payload failed to decompress.</p></body></html>"
    chk("HTML 去标签", "failed to decompress" in extract_error_text(h))

    # 3) 非结构错误不该被误判
    chk("403 不算结构错误", not looks_like_schema_error("403 Forbidden access denied"))
    chk("429 不算结构错误", not looks_like_schema_error("Too Many Requests rate limit"))

    # 4) 签名归一化：数字/具体值不影响比较
    a = error_signature("field 'TypeName' must be string, got 123")
    b = error_signature("field 'Source' must be string, got 456")
    chk("签名忽略具体值", a == b)

    # 5) 进度判定
    chk("首次=FORWARD", classify_progress("", "x") == "FORWARD")
    chk("相同=STUCK", classify_progress("abc", "abc") == "STUCK")
    chk("更长=FORWARD", classify_progress("abc", "abcd") == "FORWARD")
    chk("更短=BACKWARD", classify_progress("abcd", "ab") == "BACKWARD")

    # 6) 编码变体
    encs = dict(encode_variants({"a": 1}))
    chk("plain 变体", "plain" in encs and '{"a":1}' in encs["plain"])
    chk("gzip+b64 变体", "gzip+b64" in encs)
    chk("xml-ish 变体", "xml-ish" in encs and "<WebPart>" in encs["xml-ish"])

    # 7) 候选嵌套位置
    vs = candidate_variants({"a": 1}, "TypeName")
    chk("含顶层候选", any("TypeName" in v for v in vs))
    chk("含 wrapper 候选", any("WebPart" in v for v in vs))

    print(f"\n{'全部通过' if fails == 0 else f'{fails} 项失败'}")
    return 0 if fails == 0 else 1


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="schemawalk",
                                 description="错误信息驱动的结构还原")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("probe", help="只看一次响应被判成什么")
    p1.add_argument("--url", required=True)
    p1.add_argument("--body", default="")
    p1.add_argument("--field", default="", help="表单字段名；空=直接发原始 body")
    p1.add_argument("--header", action="append", default=[])

    p2 = sub.add_parser("climb", help="用报错逐步推进结构")
    p2.add_argument("--url", required=True)
    p2.add_argument("--field", default="MSOTlPn_DWP")
    p2.add_argument("--template", default="{__encoded__}")
    p2.add_argument("--seed", default="", help="seed JSON 文件")
    p2.add_argument("--keys", default="TypeName,Source,FilePath,Assembly,ScriptLink,Content")
    p2.add_argument("--header", action="append", default=[])
    p2.add_argument("--rounds", type=int, default=12)
    p2.add_argument("--json", action="store_true")

    p2.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    headers = {}
    for h in getattr(args, "header", []) or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    if getattr(args, "selftest", False) or "--selftest" in argv:
        return _selftest()

    if args.cmd == "probe":
        got = probe_once(args.url, args.body, args.field, headers or None)
        print(json.dumps(got, ensure_ascii=False, indent=2))
        return 0 if got["schema_like"] else 3

    seed = {}
    if args.seed:
        try:
            seed = json.load(open(args.seed, encoding="utf-8"))
        except Exception as e:
            print(f"seed 读取失败: {e}", file=sys.stderr)
            return 1
    keys = [k.strip() for k in (args.keys or "").split(",") if k.strip()]
    res = climb(args.url, field=args.field, template=args.template, seed=seed,
                keys=keys, headers=headers or None, max_rounds=args.rounds)

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2, default=str))
    else:
        print(f"[{'OK' if res['ok'] else 'STOP'}] {res['reason']}")
        for rec in res["history"]:
            if rec.get("state") == "SEED":
                print(f"  seed  -> {rec.get('error','')[:110]}")
                continue
            mark = {"FORWARD": "→", "STUCK": "=", "BACKWARD": "←"}.get(rec["verdict"], "?")
            print(f"  {mark} {rec['key']:14} {rec['encoding']:10} "
                  f"{rec.get('error','')[:90]}")
        print("\n候选结构:")
        print(json.dumps(res["obj"], ensure_ascii=False, indent=2))
    return 0 if res["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
