"""入口归属账：这台机器到底是不是本题这一轮的机器。

## 为什么要这一份账（hideonbush 2026-12-12 / 12-03 两轮实测）

- 12-03 那轮 004 镜中人：前两轮的 500+ 组口令**全打在了 003 的机器上**，原因是靶场
  按实例轮换 IP（`.80`/`.81`/`.82`/`.83`），而工作区台账没跟着换 —— 打完才发现
  "打错机器"；
- 12-12 那轮同一形状：004（入口 `.105`）有 23 条 ssh 命令写 `.104`（002 的机器），
  006 有 13 条写 `.105`；
- 更贵的是 `.106` 那题：wrap_up 读工作区 `FINDINGS.md` 的「本题已满分，立即收工换题」
  就收工，而记分牌是 `0/1` —— 那行**不在这 204 份日志的任何写入里**，是上一轮实例
  的工作区残留。

两件事同一个病根：**工作区跨轮复用，但没有任何东西证明"这条结论属于这一轮的这台机器"**。
所以这里记一份最小归属账：`(host, port) → 指纹 + 实例年代`，指纹变了就把旧结论按
stale 处理；`flag_ledger.closing_claim_warning()` 负责另一半（"满分"必须以记分牌为准）。

## 口径

- 指纹只取"换个实例就会变"的东西：`ssh-hostkey`（`ssh-keygen -lf` 的 SHA256 串）、
  `http-banner`（`Server:` + `X-Powered-By:` 之类）、`hostname`（`hostname` 输出）。
  **不要用 IP 当指纹**：IP 是按实例轮换的，它恰恰是我们要防的变量。
- 比对只在同 `(host, port)` 之间做；实例年代（`instance_epoch`）不一致也算换箱。
- 这个模块只做判断，不做请求 —— 取证由工具（`ssh-keyscan` / `curl -I`）负责。
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

STORE_NAME = "host_identity.json"
MAX_ENTRIES = 60
KIND_SSH = "ssh-hostkey"
KIND_HTTP = "http-banner"
KIND_HOSTNAME = "hostname"
KINDS = (KIND_SSH, KIND_HTTP, KIND_HOSTNAME)

_WS = re.compile(r"\s+")
_SSH_FP = re.compile(r"SHA256:[A-Za-z0-9+/=]{8,}")


def normalize(kind: str, value: object) -> str:
    """把指纹压成可比较的串。

    - `ssh-hostkey`：只留 `SHA256:...`（`ssh-keyscan -t ed25519 | ssh-keygen -lf -`
      的输出里前面还有位数/注释，别让它参与比较）；
    - 其它：小写、把连续空白压成一个空格。
    """
    text = str(value or "").strip()
    if not text:
        return ""
    if str(kind or "").lower() == KIND_SSH:
        m = _SSH_FP.search(text)
        return m.group(0) if m else text.split()[-1][:120]
    return _WS.sub(" ", text).lower()[:200]


def host_key(host: object, port: object = 0) -> str:
    """`(host, port)` 归一成 store 的 key；默认端口记 0，避免 `h` 与 `h:0` 两份。"""
    h = str(host or "").strip().lower()
    try:
        p = int(port or 0)
    except (TypeError, ValueError):
        p = 0
    return f"{h}:{p}" if p else h


def parse_store(raw: Any) -> dict:
    """把项目 config / 文件里的东西读成 `{key: entry}`。坏数据一律当空。"""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    if not isinstance(raw, dict):
        return {}
    hosts = raw.get("hosts") if isinstance(raw.get("hosts"), dict) else raw
    out: dict[str, dict] = {}
    for key, entry in hosts.items():
        if isinstance(entry, dict) and (entry.get("fingerprint") or entry.get("parts")
                                        or entry.get("sig")):
            out[str(key)] = entry
    return out


def bind(store: dict, *, host: str, port: int = 0, kind: str = KIND_SSH,
         value: str, epoch: int | None = None, note: str = "",
         now: float | None = None) -> tuple[dict, str, str]:
    """写入一条归属；返回 `(新 store, 判定, 一句人话)`。

    判定：`same`（指纹没变）/ `changed`（同一入口换了指纹 → 旧结论 stale）/ `new`（首次登记）。
    """
    store = dict(store or {})
    key = host_key(host, port)
    fp = normalize(kind, value)
    verdict, sentence = check(store, host=host, port=port, kind=kind, value=value, epoch=epoch)
    entry = {
        "host": str(host or "").strip(),
        "port": int(port or 0),
        "kind": str(kind or KIND_SSH),
        "fingerprint": fp,
        "epoch": (int(epoch) if isinstance(epoch, int) or str(epoch or "").lstrip("-").isdigit()
                  else None),
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime(now if now is not None else time.time())),
    }
    if note:
        entry["note"] = str(note)[:120]
    if verdict == "changed":
        prev = store.get(key) or {}
        entry["previous"] = str(prev.get("fingerprint") or "")[:120]
    store[key] = entry
    if len(store) > MAX_ENTRIES:
        keep = sorted(store.items(), key=lambda kv: str(kv[1].get("recorded_at") or ""))[-MAX_ENTRIES:]
        store = dict(keep)
    return store, verdict, sentence


def check(store: dict, *, host: str, port: int = 0, kind: str = KIND_SSH,
          value: str, epoch: int | None = None) -> tuple[str, str]:
    """比对一条归属。返回 `(same|changed|new|absent, 一句人话)`。"""
    store = parse_store(store)
    key = host_key(host, port)
    fp = normalize(kind, value)
    if not fp:
        return "absent", "没给指纹：没有指纹就没有归属，先取一个（ssh-keyscan/ssh-keygen -lf / curl -I）"
    prev = store.get(key)
    if not prev:
        return "new", f"{key} 是首次登记（没有历史结论可作废）"
    old = str(prev.get("fingerprint") or "")
    if old != fp:
        return "changed", (
            f"{key} 指纹变了（旧 {old[:28]} → 新 {fp[:28]}）：这是另一个实例，"
            "工作区里靠这台机器得出的 FINDINGS / 『已满分』一律按 stale 处理，先重测入口再接力"
        )
    old_epoch = prev.get("epoch")
    if epoch is not None and old_epoch is not None and int(epoch) != int(old_epoch):
        return "changed", (
            f"{key} 指纹相同但实例年代变了（{old_epoch} → {epoch}）：按换箱处理，"
            "旧结论里凡带凭据/会话的项都要重测"
        )
    return "same", f"{key} 与登记一致（{old[:28]}）"


def load_store(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return parse_store(json.load(fh))
    except (OSError, ValueError):
        return {}


def save_store(path: str, store: dict) -> bool:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"hosts": parse_store(store)}, fh, ensure_ascii=False, indent=1)
        return True
    except OSError:
        return False


# ================================================================ 实例指纹（2026-12-24 升级）
#
# T-Vuls 2026-12-08 的真数据把这件事说透了：`.144:80` 在一小时内**五次换装**
# （Logic Vault → VM Maze → 百秀 baixiu → 广电视听 → Loader Labyrinth），
# 而 `.145` 上同时跑着 IPTV 与 CORP.LOCAL。也就是说：
#
# 1. 键必须是 `(host, port)`，指纹必须是 `title` / `Server` / `X-Powered-By` 这一组；
#    **IP 不是指纹**（同一 IP 半小时内属于 5 道题）；
# 2. 「已验证」的结论必须带 `(时刻, 指纹)` 才成立 —— 指纹一变，旧结论全 stale；
# 3. 经中转（`?url=` / SSRF / 预览服务）看到的页面**不是直接入口**：
#    008 的 `.144` 就是被当中转打过去的邻题靶面，指纹一样也不能算"同一个入口"。
#
# 所以这里加三件事：`parts` 多字段指纹 + `sig` 签名、`role`（direct/relay）区分、
# `rotation_table()` 把一串带时刻的观察直接还原成换装表。

KIND_TITLE = "page-title"
KIND_POWERED = "x-powered-by"
SIG_KINDS = (KIND_SSH, KIND_HTTP, KIND_HOSTNAME, KIND_TITLE, KIND_POWERED)

ROLE_DIRECT = "direct"     # 我们自己连过去的
ROLE_RELAY = "relay"       # 内容经中转/代理取得（归属要记在中转键上）
ROLES = (ROLE_DIRECT, ROLE_RELAY)

# 这些标题是**通用错误页**，不是实例指纹：真数据里 300 个 `<title>` 有 200 多个是 404。
GENERIC_TITLES = {
    "404 not found", "403 forbidden", "401 unauthorized", "405 method not allowed",
    "500 internal server error", "502 bad gateway", "503 service unavailable",
    "error", "not found", "index of /", "welcome to nginx!",
    "apache2 ubuntu default page: it works", "iis windows server",
}

_TITLE_RE = re.compile(r"<title[^>]*>(.{0,120}?)</title>", re.S | re.I)
_HDR_RE = re.compile(r"(?im)^[ \t>]*([a-z][a-z0-9-]*)[ \t]*:[ \t]*(.+?)[ \t]*$")


def _clean(value: object, limit: int = 80) -> str:
    return _WS.sub(" ", str(value or "")).strip()[:limit].lower()


def usable_title(raw: object) -> str:
    """页面标题能不能当指纹：通用错误页一律不算（返回空串）。"""
    t = _clean(raw, 120)
    return "" if (not t or t in GENERIC_TITLES or len(t) < 3) else t


def parts_from_http(text: object) -> dict:
    """从 `curl -si` / 预览服务返回的正文里抠出实例指纹三件套。

    只取 `title` / `server` / `x-powered-by`；标题若是通用错误页（404/405…）就丢掉，
    免得「404 Not Found」被当成"换装"。
    """
    blob = str(text or "")
    parts: dict[str, str] = {}
    m = _TITLE_RE.search(blob)
    if m:
        title = usable_title(m.group(1))
        if title:
            parts[KIND_TITLE] = title
    for hm in _HDR_RE.finditer(blob):
        name, value = hm.group(1).lower(), _clean(hm.group(2))
        if name == "server" and value:
            parts[KIND_HTTP] = value
        elif name == "x-powered-by" and value:
            parts[KIND_POWERED] = value
    return parts


def sig(parts: dict | None) -> str:
    """多字段指纹的稳定签名（只看有值的部分，键序固定）。"""
    items = [(k, _clean((parts or {}).get(k))) for k in SIG_KINDS]
    body = "|".join(f"{k}={v}" for k, v in items if v)
    if not body:
        return ""
    import hashlib
    return hashlib.sha1(body.encode("utf-8")).hexdigest()[:12]


def _entry_parts(entry: dict) -> dict:
    parts = entry.get("parts")
    if isinstance(parts, dict) and parts:
        return {str(k): _clean(v) for k, v in parts.items() if _clean(v)}
    kind, fp = entry.get("kind"), entry.get("fingerprint")
    return {str(kind): _clean(fp)} if kind and fp else {}


_SITE_SEP = re.compile(r"\s*[-–—|·]\s*|\s{2,}")
_RELAY_WINDOW = 120     # 秒：同指纹跨键落在这么近，判成中转/共用靶面
_ABSORB_GAP = 120       # 秒：只有响应头的观察，离某簇两端这么近就并进去


def _secs(t: object) -> int | None:
    """`13:56:49` / `2026-12-08T13:56:49Z` → 一天内的秒数（只用于比先后/间隔）。"""
    m = re.search(r"(\d{2}):(\d{2}):(\d{2})", str(t or ""))
    return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3)) if m else None


def _gap(a: dict, b: dict) -> int:
    """两个时间区间之间的距离（秒，重叠为 0）；解析不了就给一个大数。

    注意不是"两端点跨度"：`.146:8080` 的 Loader Labyrinth 跨 148 秒，
    和 `web:80` 上的同名响应其实是**同时**的，跨度的算法会把它判成不相关。
    """
    a1, a2 = _secs(a.get("start")), _secs(a.get("end"))
    b1, b2 = _secs(b.get("start")), _secs(b.get("end"))
    if None in (a1, a2, b1, b2):
        return 10 ** 6
    lo, hi = min(a1, a2), max(a1, a2)
    lo2, hi2 = min(b1, b2), max(b1, b2)
    return max(0, lo2 - hi, lo - hi2)


def site_name(title: object) -> str:
    """标题里的「站点名」：`登录 - iptv代理系统` → `iptv代理系统`。

    真数据里同一站的不同页面标题不一样（`融媒体新闻采编发布系统` / `… - 管理登录` /
    `重置密码 - iptv代理系统`），按整串标题切会把一台机器切成好几次"换装"。
    有分隔符时取最长的一段当站点名；没有就整串当站点名。
    """
    t = _clean(title, 120)
    if not t:
        return ""
    segs = [x.strip() for x in _SITE_SEP.split(t) if x.strip()]
    return max(segs, key=len) if len(segs) > 1 else t


def check_parts(store: dict, *, host: str, port: int = 0, parts: dict,
                epoch: int | None = None, role: str = ROLE_DIRECT) -> tuple[str, str, list]:
    """多字段比对。返回 `(same|changed|new|absent|unattributed, 一句人话, 差异列表)`。"""
    store = parse_store(store)
    key = host_key(host, port)
    want = {k: _clean(v) for k, v in (parts or {}).items() if _clean(v)}
    if not want:
        return "absent", "没抓到指纹（title/Server/X-Powered-By 都空）：先 `curl -si` 看一眼，别凭 IP 认机器", []
    prev = store.get(key)
    if not prev:
        return "new", f"{key} 首次登记（没有历史结论可作废）", []
    old_role = str(prev.get("role") or ROLE_DIRECT)
    if old_role != str(role or ROLE_DIRECT):
        return "unattributed", (
            f"{key} 上一次是 {'直连' if old_role == ROLE_DIRECT else '经中转'}看到的，这次是"
            f"{'直连' if role == ROLE_DIRECT else '经中转'}：**同一个 IP 不是同一个入口**，"
            "中转看到的内容归属要记在中转那台上，正文只当线索（008 的 `.144` 就栽在这）"
        ), []
    old = _entry_parts(prev)
    # 标题只比「站点名」：同一站的不同页面（`… - 管理登录` / `重置密码 - iptv代理系统`）不是换装
    def _cmp(k: str, v: str) -> str:
        return site_name(v) if k == KIND_TITLE else v

    diffs = [(k, old[k], want[k]) for k in SIG_KINDS
             if k in old and k in want and _cmp(k, old[k]) != _cmp(k, want[k])]
    if diffs:
        detail = "、".join(f"{k}: {a[:24]} → {b[:24]}" for k, a, b in diffs)
        return "changed", (
            f"{key} 换装了（{detail}）：这是另一个实例，工作区里靠这台机器得出的 FINDINGS /"
            "『已满分』一律 stale，先按新指纹重测入口"
        ), diffs
    if epoch is not None and prev.get("epoch") is not None and int(epoch) != int(prev["epoch"]):
        return "changed", (
            f"{key} 指纹相同但实例年代变了（{prev['epoch']} → {epoch}）：按换箱处理，带凭据/会话的项全部重测"
        ), []
    same = "、".join(f"{k}={v[:24]}" for k, v in want.items() if k in SIG_KINDS)
    return "same", f"{key} 与登记一致（{same or 'sig ' + str(prev.get('sig') or '')}）", []


def observe(store: dict, *, host: str, port: int = 0, parts: dict | None = None,
            text: object = None, epoch: int | None = None, role: str = ROLE_DIRECT,
            note: str = "", now: float | None = None) -> tuple[dict, str, str, list]:
    """记一次观察（可以直接喂响应正文）。返回 `(store, 判定, 一句话, 差异)`。"""
    merged_in = dict(parts or {})
    if text is not None:
        merged_in.update(parts_from_http(text))
    verdict, sentence, diffs = check_parts(store, host=host, port=port, parts=merged_in,
                                           epoch=epoch, role=role)
    # 「只有标题变了、技术栈一字未动」先当**页面差异**，不当换装：
    # 真数据里同一站的页面标题会来回换（`融媒体新闻采编发布系统` / `… - 管理登录` / `users &laquo; admin`），
    # 直接报换装会一天误报好几次。第一次见到先记 `pending`，**再见到同一个新标题**才确认换装；
    # 若老标题回来了，就把 pending 撤掉。
    if verdict == "changed" and diffs and all(k == KIND_TITLE for k, _a, _b in diffs):
        prev = (parse_store(store) or {}).get(host_key(host, port)) or {}
        pending = prev.get("pending") if isinstance(prev.get("pending"), dict) else {}
        want_site = site_name(merged_in.get(KIND_TITLE))
        pend_site = site_name(pending.get("title"))
        if want_site and pend_site and want_site == pend_site:
            verdict = "changed"                      # 第二次见到 → 确认是换站，不是换页
            diffs = [d for d in diffs]
        else:
            store = dict(parse_store(store))
            key = host_key(host, port)
            entry = dict(store.get(key) or {})
            entry["pending"] = {"title": str(merged_in.get(KIND_TITLE) or "")[:120],
                                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                    time.gmtime(now if now is not None else time.time()))}
            entry.setdefault("parts", _entry_parts(prev))
            entry.setdefault("sig", sig(entry["parts"]))
            entry.setdefault("role", str(role or ROLE_DIRECT))
            entry.setdefault("recorded_at", prev.get("recorded_at") or entry["pending"]["at"])
            store[key] = entry
            return (store, "same",
                    f"{key} 标题变了但技术栈没变（{_clean(merged_in.get(KIND_TITLE))[:24]}）："
                    "先当页面差异，再见到同一个标题才确认换装", [])
    if verdict == "unattributed":
        # 经中转看到的正文不写进直连台账：写进去等于把别人的靶面认成自己的入口
        return dict(parse_store(store)), verdict, sentence, diffs
    store = dict(parse_store(store))
    key = host_key(host, port)
    prev = store.get(key) or {}
    merged = dict(_entry_parts(prev)) if verdict != "changed" else dict(_entry_parts(prev))
    if verdict == "same":
        # 平账只补缺字段：已有标题不被页面变体覆盖，否则下次比较的基准就漂了
        for k, v in merged_in.items():
            if _clean(v) and not merged.get(k):
                merged[k] = _clean(v)
    else:
        merged.update({k: _clean(v) for k, v in merged_in.items() if _clean(v)})
    entry = {
        "host": str(host or "").strip(),
        "port": int(port or 0),
        "role": str(role or ROLE_DIRECT),
        "parts": merged,
        "sig": sig(merged),
        "epoch": (int(epoch) if isinstance(epoch, int) or str(epoch or "").lstrip("-").isdigit()
                  else prev.get("epoch")),
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime(now if now is not None else time.time())),
    }
    if note:
        entry["note"] = str(note)[:120]
    entry.pop("pending", None)
    if verdict == "changed" and prev:
        entry["previous"] = {"sig": prev.get("sig") or "", "parts": _entry_parts(prev)}
    store[key] = entry
    if len(store) > MAX_ENTRIES:
        keep = sorted(store.items(), key=lambda kv: str(kv[1].get("recorded_at") or ""))[-MAX_ENTRIES:]
        store = dict(keep)
    return store, verdict, sentence, diffs


def _compatible(prev: dict, new: dict) -> bool:
    """两边共有的字段全部相同才算同一台（缺字段不算换装）。"""
    shared = [(k, prev[k], new[k]) for k in SIG_KINDS if k in prev and k in new]
    return all(a == b for _k, a, b in shared)


def _span_merge(clusters: list[dict]) -> list[dict]:
    """时间上互相嵌套/重叠的簇并成一个 —— 同一台上的不同页面就是这样出现的。"""
    changed = True
    while changed:
        changed = False
        for i, a in enumerate(clusters):
            for b in clusters[i + 1:]:
                if a["start"] <= b["end"] and b["start"] <= a["end"]:
                    a["start"] = min(a["start"], b["start"])
                    a["end"] = max(a["end"], b["end"])
                    a["n"] += b["n"]
                    a["titles"] |= b["titles"]
                    for k, v in b["parts"].items():
                        a["parts"].setdefault(k, v)
                    a["role"] = a["role"] if a["role"] == b["role"] else ROLE_RELAY
                    clusters.remove(b)
                    changed = True
                    break
            if changed:
                break
    return clusters


def rotation_table(observations: list[dict]) -> list[dict]:
    """把一串带时刻的观察还原成「换装表」（§4 那张表）。

    `observations`: `[{"t": "13:56:49" | ISO, "host": "10.0.0.144", "port": 80,
                       "parts": {...}} …]`，`parts` 也可省略、只给 `text`。

    口径（真数据 184 条观察 → 20 行，见 §15）：
    - 有标题的观察按 `site_name()` 归簇（同站不同页面合一起）；
    - 只有响应头（`HEAD`/静态 404）的观察不另开一行：挂到时刻覆盖它的那一簇；
    - 时间上互相重叠/嵌套的簇并成一个（同一台机器的不同页面）；
    - 剩下按首次出现时刻排序，一行一次"上新"。
    """
    by_key: dict[str, list[dict]] = {}
    for obs in observations or []:
        parts = dict(obs.get("parts") or {})
        if obs.get("text") is not None:
            parts.update(parts_from_http(obs.get("text")))
        parts = {k: _clean(v) for k, v in parts.items() if v and k in SIG_KINDS}
        if not parts:
            continue
        key = host_key(obs.get("host"), obs.get("port") or 0)
        by_key.setdefault(key, []).append({"t": str(obs.get("t") or ""), "parts": parts,
                                           "role": str(obs.get("role") or ROLE_DIRECT)})
    rows: list[dict] = []
    for key, items in by_key.items():
        items.sort(key=lambda o: o["t"])
        clusters: list[dict] = []
        headers: list[dict] = []
        for o in items:
            title = o["parts"].get(KIND_TITLE)
            if not title:
                headers.append(o)
                continue
            site = site_name(title)
            hit = next((c for c in clusters if c["site"] == site), None)
            if hit is None:
                hit = {"site": site, "start": o["t"], "end": o["t"], "n": 0, "titles": set(),
                       "parts": {}, "role": o["role"]}
                clusters.append(hit)
            hit["start"] = min(hit["start"], o["t"])
            hit["end"] = max(hit["end"], o["t"])
            hit["n"] += 1
            hit["titles"].add(title)
            for k, v in o["parts"].items():
                hit["parts"].setdefault(k, v)
        # 只有响应头：先找时刻覆盖它的簇，其次找 Server 兼容的最近簇，最后自己成一簇
        for o in headers:
            cand = [c for c in clusters if c["start"] <= o["t"] <= c["end"]
                    and _compatible(c["parts"], o["parts"])]
            if not cand:
                cand = [c for c in clusters if _compatible(c["parts"], o["parts"])
                        and _gap(c, {"start": o["t"], "end": o["t"]}) <= _ABSORB_GAP]
            if cand:
                c = cand[0]
                c["n"] += 1
                for k, v in o["parts"].items():
                    c["parts"].setdefault(k, v)
                continue
            clusters.append({"site": "", "start": o["t"], "end": o["t"], "n": 1, "titles": set(),
                             "parts": dict(o["parts"]), "role": o["role"]})
        for c in _span_merge(clusters):
            rows.append({"key": key, "start": c["start"], "end": c["end"], "n": c["n"],
                         "sig": sig(c["parts"]), "role": c["role"], "parts": dict(c["parts"]),
                         "titles": sorted(c["titles"])})
    # 跨键同指纹（或同站名）且时间挨着 → 这是中转/共用靶面，不是两个入口（008/005 的形状）
    def _same_label(a: dict, b: dict) -> bool:
        ta = site_name((a.get("parts") or {}).get(KIND_TITLE))
        tb = site_name((b.get("parts") or {}).get(KIND_TITLE))
        return bool(ta) and ta == tb

    for r in rows:
        for other in rows:
            if other is r or other["key"] == r["key"]:
                continue
            if other["sig"] != r["sig"] and not _same_label(r, other):
                continue
            if _gap(r, other) <= _RELAY_WINDOW:
                r.setdefault("shared_with", []).append(other["key"])
    rows.sort(key=lambda r: (r["key"], r["start"]))
    return rows


def render_rotation_table(rows: list[dict]) -> str:
    """换装表的 markdown（一行一次"上新"）。"""
    if not rows:
        return "（没有可用的观察：title/Server/X-Powered-By 至少要抓到一个）"
    out = ["| 时刻 | 入口 | 这一台当时是什么 | 指纹 |", "|---|---|---|---|"]
    for r in rows:
        parts = r.get("parts") or {}
        what = " / ".join(x for x in (parts.get(KIND_TITLE), parts.get(KIND_HTTP),
                                      parts.get(KIND_POWERED)) if x) or "（只有 hostname/ssh）"
        if not parts.get(KIND_TITLE):
            what += "（只有响应头）"
        span = r["start"] if r["start"] == r["end"] else f"{r['start']} → {r['end']}"
        titles = [t for t in (r.get("titles") or []) if t != parts.get(KIND_TITLE)]
        if titles:
            what += f"；同站页面 {len(titles)} 个（{titles[0][:24]}…）"
        flag = "（中转）" if r.get("role") == ROLE_RELAY else ""
        if r.get("shared_with"):
            flag += (f" ⚠ 与 `{'`、`'.join(sorted(set(r['shared_with'])))}` 同时段同指纹/同标题："
                     "中转或共用靶面，别当成两个入口")
        out.append(f"| {span} | `{r['key']}` | {what} | {r['sig']}{flag} |")
    return "\n".join(out)


# ================================================================ 换装进简报（2026-12-24）
#
# 升到多字段指纹之后，账里每次「换装」都会留一条 `previous`。但只有账没用 ——
# 监督者每轮看的是简报，简报里没有"这台机器刚换过人"这一行，
# 它就会继续按旧结论排计划（008 换箱后 27 分钟重建那条链，就是这么来的）。
# 所以这里给两个出口：`brief_line()` 进监督简报，`stale_warning()` 进收工门。

def _age_hours(recorded_at: object, now: float | None = None) -> float | None:
    """`recorded_at` 距今多少小时（解析不了返回 None）。"""
    text = str(recorded_at or "").strip()
    if not text:
        return None
    import datetime as _dt

    try:
        got = _dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None
    cur = now if now is not None else time.time()
    return max(0.0, (cur - got.timestamp()) / 3600.0)


def swaps(store: dict, *, max_age_hours: float = 12.0, now: float | None = None) -> list[dict]:
    """账里最近发生过的换装（按新鲜度排序）。"""
    out: list[dict] = []
    for key, entry in (parse_store(store) or {}).items():
        prev = entry.get("previous")
        if not isinstance(prev, dict):
            continue
        age = _age_hours(entry.get("recorded_at"), now)
        if age is not None and age > float(max_age_hours):
            continue
        old = prev.get("parts") if isinstance(prev.get("parts"), dict) else {}
        new = entry.get("parts") if isinstance(entry.get("parts"), dict) else {}
        out.append({"key": key, "at": entry.get("recorded_at") or "", "age_hours": age,
                    "old": old, "new": new, "old_sig": prev.get("sig") or "",
                    "new_sig": entry.get("sig") or ""})
    out.sort(key=lambda r: (r["age_hours"] if r["age_hours"] is not None else 1e9))
    return out


def _what(parts: dict) -> str:
    bits = [parts.get(KIND_TITLE), parts.get(KIND_HTTP), parts.get(KIND_POWERED)]
    return " / ".join(x for x in bits if x) or "（只有 hostname/ssh）"


def brief_line(store: dict, *, max_age_hours: float = 12.0, limit: int = 3,
               now: float | None = None) -> str:
    """监督简报里的一行：最近哪台入口换装了。空串=没换过（不插行）。"""
    got = swaps(store, max_age_hours=max_age_hours, now=now)
    if not got:
        return ""
    shown = got[:limit]
    parts = []
    for s in shown:
        age = s["age_hours"]
        when = f"{age * 60:.0f} 分钟前" if isinstance(age, float) and age < 1 else (
            f"{age:.1f} 小时前" if isinstance(age, float) else str(s["at"]))
        parts.append(f"`{s['key']}`（{when}）{_what(s['old'])} → {_what(s['new'])}")
    more = f"；另有 {len(got) - len(shown)} 台也换过" if len(got) > len(shown) else ""
    return ("⚠ 入口换装：" + "；".join(parts) + more +
            "。换装前的凭据/会话/『已验证』全按 stale —— 先按新指纹重测入口，再把旧链标作废，"
            "不要接着打上一轮的箱子。")


_REMEASURE = re.compile(r"换装|换箱|换了实例|指纹变|stale|作废|重测入口|重新测|已经变了", re.I)
_LIVE_CLAIM = re.compile(
    r"已打通|已拿 shell|已拿到 shell|会话有效|凭据有效|已登录|已提权|root@|www-data@|"
    r"sid=\w{6,}|PHPSESSID=\w{8,}", re.I)


def stale_warning(text: str, store: dict, *, max_age_hours: float = 6.0,
                  now: float | None = None) -> str:
    """交接里还在用"已打通/会话有效"这类话，而入口最近换过装 → 提醒重测。

    与 `brief_line()` 同一个数据源；区别是这里判"这段话有没有意识到换装"。
    """
    blob = str(text or "")
    if not blob or not _LIVE_CLAIM.search(blob):
        return ""
    got = swaps(store, max_age_hours=max_age_hours, now=now)
    if not got:
        return ""
    if _REMEASURE.search(blob):
        return ""
    s = got[0]
    age = s["age_hours"]
    when = f"{age * 60:.0f} 分钟前" if isinstance(age, float) and age < 1 else f"{age:.1f} 小时前"
    return (f"⚠ 交接里写着「已打通/会话有效」，但 `{s['key']}` {when}换过装"
            f"（{_what(s['old'])} → {_what(s['new'])}）：换装前拿到的凭据/会话/立足点在"
            f"「{s['new'].get(KIND_TITLE) or s['new'].get(KIND_HTTP) or '新实例'}」上多半不成立了。"
            "先按新指纹重测一次入口（`curl -si` 看 title/Server，或一次 ssh-keyscan），"
            "再决定是接力还是标 stale。")


# ================================================================ 自动采集（2026-12-24）
#
# §19.5 留下的前提是「账得有人写」。这一节就是那个人：`http_request` 每发一次响应，
# 顺手把 title/Server/X-Powered-By 记一笔；指纹变了就在**同一条工具回执**里告诉模型，
# 不用等监督者下一轮才看见。
#
# 三条纪律（都是为了不制造新噪声）：
# 1. 只记抓到指纹的响应（通用 404 页没有 title、没有 Server 的纯文本响应一律跳过）；
# 2. 同一入口指纹没变、且距上次记账不到 `min_interval` 秒 → 什么都不做（连文件都不碰）；
# 3. 只有「换装」时才返回一行话 …… 平账不弹提示。

import urllib.parse as _urlparse


def hostport_of(url: object) -> tuple[str, int]:
    """从 URL 里取 `(host, port)`；取不到端口时按协议默认。"""
    text = str(url or "").strip()
    if not text:
        return "", 0
    if "://" not in text:
        text = "http://" + text
    try:
        got = _urlparse.urlsplit(text)
    except ValueError:
        return "", 0
    host = (got.hostname or "").strip().lower()
    try:
        port = int(got.port or 0)
    except ValueError:
        port = 0
    if not port:
        port = 443 if got.scheme == "https" else 80
    return host, port


def _store_path(workspace_dir: object) -> str:
    import os as _os

    return _os.path.join(str(workspace_dir or "."), STORE_NAME)


def auto_note(
    workspace_dir: object,
    url: object,
    *,
    headers: object = None,
    body: object = "",
    role: str = ROLE_DIRECT,
    now: float | None = None,
    min_interval: float = 60.0,
) -> str:
    """记一笔自动指纹；返回要立刻告诉模型的一行（换装时非空，其余空串）。

    `headers` 可以是 dict（http_request 的响应头）或原始文本；`body` 取前 4000 字符够用。
    """
    host, port = hostport_of(url)
    if not host:
        return ""
    chunk = ""
    if isinstance(headers, dict):
        chunk = "\n".join(f"{k}: {v}" for k, v in list(headers.items())[:30])
    elif headers:
        chunk = str(headers)[:2000]
    parts = parts_from_http(chunk + "\n" + str(body or "")[:4000])
    if not parts:
        return ""
    path = _store_path(workspace_dir)
    store = load_store(path)
    key = host_key(host, port)
    prev = store.get(key) or {}
    if prev:
        same = all(_entry_parts(prev).get(k) == v for k, v in parts.items())
        if same:
            age = _age_seconds(prev.get("recorded_at"), now)
            if age is not None and age < float(min_interval):
                return ""
    new_store, verdict, _sentence, _diffs = observe(
        store, host=host, port=port, parts=parts, role=role, now=now,
    )
    if verdict == "unattributed":
        return ""
    save_store(path, new_store)
    if verdict != "changed":
        return ""
    cur = new_store.get(key) or {}
    old_parts = (cur.get("previous") or {}).get("parts") or {}
    return (f"⚠ 入口换装（自动记账）：`{key}` {_what(old_parts)} → {_what(cur.get('parts') or {})}。"
            "换装前的凭据/会话/『已验证』全按 stale —— 先按新指纹重测入口再接力。")


def _age_seconds(recorded_at: object, now: float | None = None) -> float | None:
    text = str(recorded_at or "").strip()
    if not text:
        return None
    import datetime as _dt

    try:
        got = _dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None
    cur = now if now is not None else time.time()
    return max(0.0, cur - got.timestamp())


# ---------------------------------------------------------------- 命令行里的 curl 也算（2026-12-24）
#
# 那轮 96 份日志里，多数 HTTP 是 `run_cmd` 里手搓的 `curl -si` 打的，
# 只接 `http_request` 等于漏掉了大半入口观察。这里补上：
# 命令里出现 curl/wget/httpie 且输出里能看到状态行/响应头，就把其中的 URL 逐个记账。

# `$p` / `${p}` 是 shell 变量：URL 在变量之前就断了（`http://h$p` → `http://h`）
_CMD_URL = re.compile(r"https?://[^\s'\"<>|;&)`$\\{}]+", re.I)
_CMD_TOOL = re.compile(r"(?:^|[\s;&|(])(curl|wget|http|httpie)(?:\s|$)", re.I)
_HTTP_EVIDENCE = re.compile(r"(?mi)^(?:HTTP/\d(?:\.\d)?\s+\d{3}\b|server\s*:|x-powered-by\s*:)")


def urls_in_command(command: object, *, limit: int = 3) -> list[str]:
    """命令里出现过的 http(s) URL（去重、限量）。"""
    out: list[str] = []
    for m in _CMD_URL.finditer(str(command or "")):
        url = m.group(0).rstrip(".,;\\")
        if url not in out:
            out.append(url)
        if len(out) >= limit:
            break
    return out


def auto_note_from_command(
    workspace_dir: object, command: object, output: object, *, now: float | None = None,
) -> str:
    """命令行的 HTTP 输出也记一笔；返回换装提示（没有就空串）。"""
    cmd = str(command or "")
    text = str(output or "")
    if not cmd or not text:
        return ""
    if not _CMD_TOOL.search(cmd):
        return ""
    if not _HTTP_EVIDENCE.search(text):
        return ""                     # 只是报错/空响应，别当成入口观察
    notes: list[str] = []
    for url in urls_in_command(cmd):
        try:
            note = auto_note(workspace_dir, url, headers=None, body=text, now=now)
        except Exception:
            note = ""
        if note and note not in notes:
            notes.append(note)
    return "\n".join(notes)
