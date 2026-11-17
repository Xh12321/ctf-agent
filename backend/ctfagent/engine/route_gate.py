"""开题闸门接线：把 `tools/route.py` 的 G0 纪律从"文档要求"变成"代码约束"。

## 为什么要有这个模块（2026-11-17 审计）

`SOP.md` 写着「写第一个手搓请求之前必须过 G0 闸门」，`prompts.py` 也反复强调，
但审计发现 **编排引擎里对 route.py 的引用为 0 次** —— 没有任何代码检查过它。
P14 复盘的核心结论是「文档化 ≠ 可执行」：152 个工具 145 个零调用，正是因为
纪律只存在于文本。这个模块把那条纪律变成一次真实的拦截。

## 语义（刻意保守，只拦"第一次"）

- **只在本项目**首次出现「对一个新入口发起渗透命令」时检查一次；
- 检查的是 `work/<code>/route.json` 是否存在（与 `route.py record` 同一路径），
  或本会话已经放过闸（内存标记），避免每条命令都跑一遍；
- 未过闸时**不执行命令**，返回一段可复制的补救指令（含 route.py 与 semroute.py），
  模型照做后重发即可 —— 这不是失败终止，只是强制先过一遍索引；
- 任何异常（缺文件/权限/环境）一律**放行**：闸门不能成为新的故障源。

## 配置

`settings.route_gate`（默认 on）。设为 off 或环境变量 `CTF_AGENT_ROUTE_GATE=off`
可关闭，便于离线调试与既有部署平滑过渡。
"""
from __future__ import annotations

import os
import re
from pathlib import Path

# 哪些命令算"对该入口的第一次渗透动作"：只看明确的侦察/利用类，
# 不含 cat/ls/python3 这类本地分析（离线建模不该被拦）。
_PROBE_RE = re.compile(
    r"(?i)\b(nmap|masscan|rustscan|dirsearch|ffuf|gobuster|feroxbuster|wfuzz|"
    r"nikto|nuclei|sqlmap|hydra|medusa|curl|wget|httpie|http)\b"
)

_gated: set[str] = set()


def _gate_enabled() -> bool:
    try:
        from ..config import settings
        flag = str(getattr(settings, "route_gate", "on") or "on").strip().lower()
        if flag in ("off", "0", "false", "no"):
            return False
    except Exception:
        pass
    return os.environ.get("CTF_AGENT_ROUTE_GATE", "on").strip().lower() not in (
        "off", "0", "false", "no")


def _workspace_task(paths: list[str]) -> str:
    """在候选路径里找工作区（含 FINDINGS.md 或 .agents 的目录）。"""
    for raw in paths:
        if not raw:
            continue
        p = Path(str(raw))
        cand = p if p.is_dir() else p.parent
        for up in (cand, cand.parent, cand.parent.parent):
            if not up or not up.is_dir():
                continue
            if (up / "FINDINGS.md").is_file() or (up / ".agents").is_dir():
                return str(up)
    return ""


def check(ctx, command: str) -> str | None:
    """返回非空字符串 = 未过闸，调用方应把该文本回给模型且**不执行命令**。"""
    if not command or not _PROBE_RE.search(command):
        return None
    if not _gate_enabled():
        return None
    project_id = str(getattr(ctx, "project_id", "") or "")
    if project_id and project_id in _gated:
        return None
    try:
        ws = _workspace_task([
            str(getattr(ctx, "workspace_dir", "") or ""),
            str(getattr(ctx, "loot_dir", "") or ""),
        ])
        if not ws:
            return None  # 拿不到工作区就放行，闸门不能成为故障源
        work = Path(ws) / "work"
        # 任一 task 已过闸即视为本项目已过（单题项目最常见）
        if work.is_dir():
            for rec in work.glob("*/route.json"):
                try:
                    if rec.is_file() and rec.stat().st_size > 0:
                        if project_id:
                            _gated.add(project_id)
                        return None
                except OSError:
                    continue
        repo = Path(__file__).resolve().parents[3]
        route_py = repo / "tools" / "route.py"
        sem_py = repo / "tools" / "semroute.py"
        if not route_py.is_file():
            return None
        shape = re.sub(r"\s+", " ", command.strip())[:160]
        msg = [
            "[开题闸门 G0 · 本条命令未执行]",
            "对入口的第一条侦察/利用命令之前，必须先过一遍能力索引 —— ",
            "这是 SOP 的硬要求，目的不是拦你，而是避免手搓掉仓库里已有的等价工具。",
            "",
            "照做（把 <形状> 换成你**实际观察到的**特征，不是题名）：",
            f"  1) python3 {route_py} record --task t1 --observe '<形状>'",
            f"  2) 无命中时用宽召回再试一次（截断词也能捞回）：",
            f"     python3 {sem_py} match --observe '<形状>'",
            "  3) 命中的工具**先跑**；确实都不适用，在 record 里补 --reason 说明后重发本命令。",
            "",
            f"（本条命令形态参考：{shape}）",
        ]
        return "\n".join(msg)
    except Exception:
        return None


def mark_gated(ctx) -> None:
    """命令成功执行后标记本项目已过闸（避免后续每条命令重复检查）。"""
    pid = str(getattr(ctx, "project_id", "") or "")
    if pid:
        _gated.add(pid)


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    class _Ctx:
        project_id = "_gate_test"
        workspace_dir = ""

    ctx = _Ctx()
    ck("离线分析命令不拦", check(ctx, "python3 solve.py") is None)
    ck("cat 不拦", check(ctx, "cat /flag") is None)
    ck("nmap 属于渗透动作", _PROBE_RE.search("nmap -p- 1.2.3.4") is not None)
    # 无工作区时放行（不能成为故障源）
    ck("无工作区放行", check(ctx, "nmap -p- 1.2.3.4") is None)
    # 关闭开关时放行
    os.environ["CTF_AGENT_ROUTE_GATE"] = "off"
    ck("开关 off 放行", check(ctx, "nmap -p- 1.2.3.4") is None)
    os.environ.pop("CTF_AGENT_ROUTE_GATE", None)
    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(selftest())