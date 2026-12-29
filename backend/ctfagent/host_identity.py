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
        if isinstance(entry, dict) and entry.get("fingerprint"):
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
