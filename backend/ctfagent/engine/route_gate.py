"""G0 自动路由：首条侦察命令先真实匹配/记录，但绝不阻塞原命令。"""
from __future__ import annotations

import os
import re
from pathlib import Path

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


def _has_route_record(workspace: str) -> bool:
    """保留历史非空记录兼容；自动路径自身还会校验真实写入结果。"""
    if not workspace:
        return False
    work = Path(workspace) / "work"
    if not work.is_dir():
        return False
    try:
        return any(rec.is_file() and rec.stat().st_size > 0 for rec in work.glob("*/route.json"))
    except OSError:
        return False


def auto_route(ctx, command: str) -> dict:
    """自动调用 tools/route.py 的同一索引，返回事件负载；异常不阻断命令。"""
    base = {"attempted": False, "recorded": False, "automatic": True}
    if not command or not _PROBE_RE.search(command) or not _gate_enabled():
        return base
    project_id = str(getattr(ctx, "project_id", "") or "")
    if project_id and project_id in _gated:
        return base
    try:
        ws = _workspace_task([
            str(getattr(ctx, "workspace_dir", "") or ""),
            str(getattr(ctx, "loot_dir", "") or ""),
        ])
        if not ws:
            return base
        if _has_route_record(ws):
            if project_id:
                _gated.add(project_id)
            return base
        repo = Path(__file__).resolve().parents[3]
        route_py = repo / "tools" / "route.py"
        if not route_py.is_file():
            raise FileNotFoundError(f"route.py 不存在: {route_py}")
        shape = re.sub(r"\s+", " ", command.strip())[:600]
        task = project_id or Path(ws).name
        expected_record = str(Path(ws) / "work" / task / "route.json")
        base.update({"attempted": True, "task": task, "observe": shape,
                     "command": command[:1000], "path": expected_record})
        import importlib.util
        spec = importlib.util.spec_from_file_location("_ctfagent_g0_auto_route", route_py)
        if spec is None or spec.loader is None:
            raise ImportError("无法加载 route.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = module.auto_record(
            task=task, workspace=ws, observe=shape,
            project_id=project_id, command=command,
        )
        path = str(result["path"])
        if not Path(path).is_file() or Path(path).stat().st_size <= 0:
            raise OSError("route.py 未产生真实非空 route.json")
        if project_id:
            _gated.add(project_id)
        count = int(result.get("matched_count") or 0)
        base.update({"recorded": True, "status": "recorded", "path": path,
                     "matched_count": count})
        base["note"] = (
            "[G0 自动路由已记录 · 原命令继续执行，无需另发 record]\n"
            f"真实记录: {path}\n命中 {count} 条；命中时先评估现成工具。\n"
            f"人工复核可执行: python3 {route_py} record --task {task} --observe '<实际观察到的形状>'"
        )
        return base
    except Exception as exc:
        if not base.get("attempted"):
            return base
        base.update({"recorded": False, "status": "error", "error": str(exc)[:300]})
        base["note"] = (
            "[G0 自动路由失败 · 不阻断原命令] " + str(exc)[:240]
            + "\n未伪造 route.json；本次失败会写 route_gate 事件。"
        )
        return base


def check(ctx, command: str) -> str | None:
    """旧式只读诊断 API；实际 run_cmd 使用 auto_route，不再用此结果阻断。"""
    if not command or not _PROBE_RE.search(command) or not _gate_enabled():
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
            return None
        if _has_route_record(ws):
            if project_id:
                _gated.add(project_id)
            return None
        repo = Path(__file__).resolve().parents[3]
        route_py = repo / "tools" / "route.py"
        sem_py = repo / "tools" / "semroute.py"
        if not route_py.is_file():
            return None
        shape = re.sub(r"\s+", " ", command.strip())[:160]
        task = project_id or Path(ws).name
        expected_record = str(Path(ws) / "work" / task / "route.json")
        return "\n".join([
            "[开题闸门 G0 · 旧式诊断；run_cmd 已改自动非阻塞]",
            f"  python3 {route_py} record --task {task} --observe '<形状>'",
            f"  当前项目真实记录路径：{expected_record}",
            f"  python3 {sem_py} match --observe '<形状>'",
            f"（本条命令形态参考：{shape}）",
        ])
    except Exception:
        return None


def mark_gated(ctx) -> None:
    """只有真实非空路由记录才标记过闸；命令成功本身不替代记录。"""
    pid = str(getattr(ctx, "project_id", "") or "")
    if not pid:
        return
    ws = _workspace_task([
        str(getattr(ctx, "workspace_dir", "") or ""),
        str(getattr(ctx, "loot_dir", "") or ""),
    ])
    if _has_route_record(ws):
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
    ck("无工作区放行", check(ctx, "nmap -p- 1.2.3.4") is None)
    os.environ["CTF_AGENT_ROUTE_GATE"] = "off"
    ck("开关 off 放行", check(ctx, "nmap -p- 1.2.3.4") is None)
    os.environ.pop("CTF_AGENT_ROUTE_GATE", None)
    print(f"\n[{'SELFTEST PASS' if not fails else 'SELFTEST FAIL'}] fails={fails}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(selftest())
