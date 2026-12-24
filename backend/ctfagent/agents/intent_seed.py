"""M11 候选意图生成：按攻击图**规则**给出下一步候选（2026-12-12）。

## 出处与缺口

清单 M11 是「Intent 运行时生成」：别家让 planner 在运行时按局面生成意图，
而不是开局写死一批。我们的现状是——intent 只由**模型**通过 `propose_intents` 提，
`supervisor` 也只是会诊；**没有一层按图状态确定性地给出候选**。
结果是：图里明明有"有凭据但没后台"、"有立足点但没横向"这类结构性缺口，
模型要自己想起来，想不起来就空转。

## 设计约束（都很重要）

1. **只提议，不写入**：候选只进指令文本，**不写进 intents 表**。
   写进去就变成"代码替模型定了方向"，会污染 M3/M5 的台账与失败指纹。
2. **纯函数、零模型调用**：只看节点标签/类型，成本可忽略。
3. **有证据**：每条候选带 `evidence`（节点 key），方便模型判断可信度。
4. **去重**：已有 open intent 里出现过的同族就不再提。
5. **上限 3 条 / ≤420 字**：这是提示，不是任务清单。
"""
from __future__ import annotations

_WEB_TECH = {"apache", "nginx", "php", "wordpress", "joomla", "drupal", "thinkphp", "flask", "django"}
_JAVA_TECH = {"java", "tomcat", "spring", "struts", "weblogic", "jboss", "jetty"}


def _tags_of(node: dict) -> set[str]:
    raw = node.get("tags") or []
    if isinstance(raw, str):
        raw = [x for x in raw.replace(",", " ").split() if x]
    return {str(t).strip().lower() for t in raw if str(t).strip()}


def seed_intents(
    nodes: list[dict] | None, *, open_intents: list | None = None,
    flags_found: int = 0, flags_needed: int = 1, limit: int = 3,
) -> list[dict]:
    """按图结构给候选意图；返回 [{tactic, target, reason, evidence}]。"""
    nodes = [n for n in (nodes or []) if isinstance(n, dict)]
    if not nodes:
        return []
    have_text = " ".join(str(x) for x in (open_intents or [])).lower()
    out: list[dict] = []

    services: list[dict] = []
    tech: set[str] = set()
    footholds: list[str] = []
    creds: list[str] = []
    internals: list[str] = []
    dangers: list[str] = []
    for n in nodes:
        tags = _tags_of(n)
        key = str(n.get("key") or "")
        ntype = str(n.get("type") or "").lower()
        if ntype == "service" or key.startswith("svc:"):
            services.append(n)
            tech |= tags & (_WEB_TECH | _JAVA_TECH)
        if ntype == "foothold" or "foothold" in tags or "shell" in tags:
            footholds.append(key)
        if ntype == "credential" or "credential" in tags or "creds" in tags:
            creds.append(key)
        if "internal" in tags:
            internals.append(key)
        if ntype == "danger":
            dangers.append(key)

    def _push(tactic: str, target: str, reason: str, evidence: list[str], dedupe: str) -> None:
        if len(out) >= max(1, int(limit)):
            return
        if dedupe and dedupe in have_text:
            return
        out.append({"tactic": tactic, "target": target, "reason": reason,
                    "evidence": [e for e in evidence if e][:3]})

    # 1) 有 web 服务但还没有立足点 → 内容枚举/备份/CVE 面
    web_svcs = [str(s.get("key") or "") for s in services
                if _tags_of(s) & _WEB_TECH] or [str(s.get("key") or "") for s in services]
    if not footholds and web_svcs:
        _push("content_enum", web_svcs[0],
              "有 Web 面但没有立足点：枚举入口/备份/源码泄漏，或确认已知 CVE 打点",
              web_svcs[:2], "content_enum")

    # 2) Java/Tomcat 面 → 默认管理接口与弱口令
    if tech & _JAVA_TECH and not footholds:
        _push("default_creds", (web_svcs or [""])[0],
              "Java 服务面：先试 /manager /actuator /host-manager 与默认口令（先低噪声探测）",
              web_svcs[:2], "default_creds")

    # 3) 有凭据但还没有 admin/后台类战果 → 凭据复用
    if creds and "admin" not in have_text:
        _push("auth_reuse", creds[0],
              "已有凭据：登录对应后台找上传/配置/导出面，把凭据换成控制权",
              creds[:2], "auth_reuse")

    # 4) 有立足点 + 内网节点 → 横向（先确认授权邻接）
    if footholds and internals:
        _push("lateral", footholds[0],
              "已有立足点且有内网节点：从当前主机的代理/转发面横向，先验连通再打",
              footholds[:1] + internals[:1], "lateral")

    # 5) 还没拿满旗 + 已有 danger 节点 → 把已确认的危险面转成取旗动作
    if int(flags_found) < int(flags_needed) and dangers:
        _push("flag_closure", dangers[0],
              "已有确认的危险面但旗没取全：把这些面直接转成取旗动作（读文件/执行/后台导出）",
              dangers[:3], "flag_closure")

    # 6) 兜底：一个候选都没有 → 回读入口与附件重新审题
    if not out:
        _push("re_read", "",
              "图里没给出可推进的结构缺口：回读入口指纹与附件，确认是不是漏了入口/端口/版本",
              [], "re_read")
    return out


def render_seeds(items: list[dict] | None, *, limit: int = 420) -> str:
    """渲染候选意图；无候选返回空串。"""
    items = [x for x in (items or []) if isinstance(x, dict) and x.get("reason")]
    if not items:
        return ""
    head = "【候选意图（代码按图生成，未经证实；挑一条做，或直接否掉）】"
    foot = "这些是结构性缺口提示，不是结论；用 `propose_intents` 把它变成你的意图再动手。"
    # 逐条截断而不是整段截断：整段 `[:limit]` 会把结尾那句"怎么用"切掉，
    # 模型就只知道有一堆提示、不知道怎么处理（实测踩过）。
    body: list[str] = []
    for it in items[:3]:
        ev = "、".join(it.get("evidence") or [])
        tail = f"（证据：{ev}）" if ev else ""
        line = f"- [{it.get('tactic')}] {str(it.get('reason') or '')[:110]}{tail}"
        cand = "\n".join([head, *body, line, foot])
        if len(cand) > limit:
            break
        body.append(line)
    if not body:
        return ""
    return "\n".join([head, *body, foot])
