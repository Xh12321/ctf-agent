"""P35-4 回归：Pi 工具扩展的加载期容错（2026-11-25）。

## 缺陷（三大试题集实测）

`pi/extensions/ctfagent-tools.ts` 在**扩展加载那一刻**对
`/api/projects/<pid>/agent-tools` 做**一次裸 fetch**：无重试、无超时、无缓存。
后端一忙或网络一抖就是

    Pi 启动失败：Error: Failed to load extension "…/ctfagent-tools.ts": fetch failed

→ 整个 Pi 进程起不来 → 那一整轮该工人缺席。

实测 36 条 error 打在 12 道题上（a-03 / a-07 / a-13 / g-02 / g-04 / g-05 /
g-12 / g-16 / g-18 / g-20 / g-21）；a-07 的 thought 里模型甚至在自行诊断这个错。

## 本文件锁死的行为

1. 加载期 fetch 有**超时**（AbortSignal.timeout）与**退避重试**；
2. 4xx 不重试（配置问题重试没意义），5xx/429 才重试；
3. 成功后把工具清单**落盘缓存**；
4. 拉取失败时**用缓存启动**（工具调用本身仍走 HTTP，后端恢复即可干活）；
5. 连缓存都没有时仍然**明确报错**，不静默降级成"没有工具的 Pi"。
"""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EXT = REPO / "pi" / "extensions" / "ctfagent-tools.ts"


def _src() -> str:
    return EXT.read_text(encoding="utf-8")


def test_extension_exists():
    assert EXT.is_file(), f"缺扩展文件 {EXT}"


def test_load_fetch_has_timeout_and_retry():
    src = _src()
    assert "fetchJsonWithRetry" in src, "加载期没有带重试的 fetch 封装"
    assert "AbortSignal.timeout" in src, "加载期 fetch 没有超时，网络抖动会一直挂着"
    assert "LOAD_TIMEOUT_MS" in src and "LOAD_ATTEMPTS" in src


def test_retry_only_on_5xx_and_429():
    src = _src()
    # 4xx 是配置问题：必须直接抛出，不能白白重试 4 次
    assert "r.status >= 500" in src and "r.status === 429" in src
    assert "HTTP ${r.status}" in src


def test_tools_cache_written_on_success():
    src = _src()
    assert "writeFileSync(" in src, "成功拉取后没有落盘缓存"
    assert "toolsCachePath(" in src
    assert "CTF_AGENT_TOOLS_CACHE" in src, "缓存路径不可覆盖，排障时无法指定"


def test_falls_back_to_cache_when_fetch_fails():
    src = _src()
    assert "readFileSync(toolsCachePath(" in src, "拉取失败时没有读缓存回落"
    assert "已改用本地缓存" in src, "回落到缓存时没有留日志，事故现场无法确认"


def test_still_raises_without_cache():
    src = _src()
    assert "拉取失败且无可用缓存" in src, "没有缓存时必须明确报错，不能静默变成无工具的 Pi"


def test_no_bare_single_shot_load_fetch():
    """回归防线：加载期不能退回成一次裸 fetch。"""
    src = _src()
    bare = 'await fetch(`${base}/api/projects/${pid}/agent-tools`, { headers })'
    assert bare not in src, "加载期又变回单次裸 fetch（P35-4 修复被回退）"


def test_pid_lookup_still_guarded():
    """没有 pid 时不该发起任何网络请求（一次性会话用不到工具）。"""
    src = _src()
    assert "if (!pid) return;" in src
