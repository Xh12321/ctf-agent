"""本机版本与 GitHub Release 对照。只提示，不自动升级。"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

_FALLBACK = "1.4.0"
_CACHE_TTL = 10 * 60
_cache: dict[str, Any] = {"at": 0.0, "payload": None}

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def local_version() -> str:
    p = REPO_ROOT / "VERSION"
    try:
        text = p.read_text(encoding="utf-8")
    except OSError:
        return _FALLBACK
    line = (text.splitlines() or [""])[0].strip()
    return line or _FALLBACK


def normalize_ver(raw: str | None) -> str:
    s = str(raw or "").strip()
    if s.lower().startswith("v") and len(s) > 1 and s[1].isdigit():
        return s[1:]
    return s


def _parse(raw: str | None):
    s = normalize_ver(raw)
    if not s:
        return None
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:
        core = s.split("+", 1)[0].split("-", 1)[0]
        parts: list[int] = []
        for bit in core.split("."):
            if not bit.isdigit():
                return None
            parts.append(int(bit))
        return tuple(parts) if parts else None
    try:
        return Version(s)
    except InvalidVersion:
        return None


def _headers() -> dict[str, str]:
    from .config import settings

    h = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ctf-agent",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = str(getattr(settings, "github_token", "") or "").strip()
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _repo_slug() -> str:
    from .config import settings

    raw = str(getattr(settings, "github_repo", "") or "").strip()
    raw = raw.removeprefix("https://github.com/").removeprefix("http://github.com/")
    raw = raw.strip("/")
    if raw.endswith(".git"):
        raw = raw[:-4]
    return raw or "ctf-agent"


def _gh_get(path: str) -> tuple[int, Any]:
    import httpx

    url = "https://api.github.com" + path
    try:
        with httpx.Client(timeout=6.0, follow_redirects=True) as client:
            r = client.get(url, headers=_headers())
    except Exception as e:
        return 0, {"message": str(e)[:240]}
    try:
        data = r.json()
    except Exception:
        data = {"message": (r.text or "")[:240]}
    return r.status_code, data


def _from_release(data: dict) -> dict[str, Any]:
    tag = str(data.get("tag_name") or "").strip()
    body = str(data.get("body") or "").strip()
    html = str(data.get("html_url") or "").strip()
    return {
        "latest_tag": tag,
        "latest": normalize_ver(tag),
        "html_url": html,
        "notes": body[:20000],
    }


def _newest_release(items: list) -> dict[str, Any] | None:
    best = None
    best_v = None
    for item in items or []:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        parsed = _parse(item.get("tag_name"))
        if parsed is None:
            continue
        if best_v is None or parsed > best_v:
            best_v = parsed
            best = item
    return _from_release(best) if best else None


def _status_for(local: str, remote: str | None) -> tuple[str, str, bool]:
    """远程没有发行、或本机不低于远程，都算最新。落后则提示可热更新。"""
    if not remote:
        return "latest", "已是最新", True
    lv = _parse(local)
    rv = _parse(remote)
    if lv is None or rv is None:
        if normalize_ver(local) == normalize_ver(remote):
            return "latest", "已是最新", True
        return "update_available", f"有新版本 v{normalize_ver(remote)}", False
    if rv > lv:
        return "update_available", f"有新版本 v{normalize_ver(remote)}", False
    return "latest", "已是最新", True


def local_payload(*, message: str = "已是最新") -> dict[str, Any]:
    local = local_version()
    slug = _repo_slug()
    return {
        "local": local,
        "latest": None,
        "latest_tag": None,
        "is_latest": True,
        "status": "latest",
        "html_url": f"https://github.com/{slug}/releases",
        "notes": "",
        "message": message,
        "repo": slug,
    }


def check_latest(*, force: bool = False) -> dict[str, Any]:
    now = time.monotonic()
    if not force and _cache["payload"] and (now - float(_cache["at"] or 0)) < _CACHE_TTL:
        return dict(_cache["payload"])

    payload = local_payload()
    slug = str(payload.get("repo") or _repo_slug())

    code, data = _gh_get(f"/repos/{slug}/releases?per_page=30")
    remote: dict[str, Any] | None = None
    if code == 200 and isinstance(data, list):
        remote = _newest_release(data)
    elif code == 200 and isinstance(data, dict) and data.get("tag_name"):
        remote = _from_release(data)

    if remote:
        payload.update({
            "latest": remote.get("latest"),
            "latest_tag": remote.get("latest_tag"),
            "html_url": remote.get("html_url") or payload["html_url"],
            "notes": remote.get("notes") or "",
        })
        st, message, is_latest = _status_for(str(payload.get("local") or ""), remote.get("latest"))
        payload["status"] = st
        payload["is_latest"] = is_latest
        payload["message"] = message
    else:
        payload["status"] = "latest"
        payload["is_latest"] = True
        payload["message"] = "已是最新"

    _cache["at"] = now
    _cache["payload"] = dict(payload)
    return payload


# ---- 源码指纹（托管部署自证）------------------------------------------------
# 动机（2026-12-03 实测）：本地验证轮挂的是 12-02 的 loop.py 快照，P71 的
# _kb_nudge 压根没进容器；而 /api/health 只回 "ok" + 版本号，看不出来跑的是旧代码。
# 托管平台上「我这次提交的代码真的生效了吗」必须一眼能答，所以把关键源文件的
# sha256 前 12 位拼成一个指纹放进 health，并在启动时打一行日志。
_SRC_FILES = (
    "backend/ctfagent/agents/tools.py",
    "backend/ctfagent/agents/prompts.py",
    "backend/ctfagent/engine/loop.py",
    "backend/ctfagent/benchmark.py",
    "backend/ctfagent/kb.py",
)


def _git_snapshot() -> dict:
    """不调 git 二进制的 HEAD 快照（镜像里通常没有 .git，那就只报 None）。"""
    git_dir = REPO_ROOT / ".git"
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return {"git_head": None, "git_dirty": None}
    sha = None
    if head.startswith("ref:"):
        ref = head.split(":", 1)[1].strip()
        try:
            sha = (git_dir / ref).read_text(encoding="utf-8").strip()[:12]
        except OSError:
            packed = git_dir / "packed-refs"
            try:
                for line in packed.read_text(encoding="utf-8").splitlines():
                    if line.endswith(" " + ref):
                        sha = line.split(" ", 1)[0][:12]
                        break
            except OSError:
                sha = None
    else:
        sha = head[:12]
    return {"git_head": sha, "git_dirty": None}


def source_fingerprint() -> dict:
    """关键源文件指纹 + VERSION + git HEAD（有 .git 时）。"""
    import hashlib

    files: dict[str, str] = {}
    parts: list[str] = []
    for rel in _SRC_FILES:
        p = REPO_ROOT / rel
        try:
            data = p.read_bytes()
        except OSError:
            files[rel.rsplit("/", 1)[-1]] = "missing"
            continue
        h = hashlib.sha256(data).hexdigest()[:12]
        files[rel.rsplit("/", 1)[-1]] = h
        parts.append(f"{rel}:{h}")
    fp = hashlib.sha256("|".join(sorted(parts)).encode()).hexdigest()[:12] if parts else ""
    out: dict[str, Any] = {"fingerprint": fp, "version": local_version(), "files": files}
    out.update(_git_snapshot())
    return out
