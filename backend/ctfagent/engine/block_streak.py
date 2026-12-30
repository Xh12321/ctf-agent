"""同一道策略门反复拦同一个人：第 3/6/12 次起，在拦截回执里加一句"换面"。

实测（hideonbush1 的 423 个会话）：82 次 `[已拦截]`，其中 53 次是
`selfdata`（读本机敏感数据）、12 次 `sshbanner`、8 次 `destructive`、9 次 other。
这些不是"守卫太严"那么简单 —— 它们说明模型在**反复试同一条已被关死的路**：
每次试都烧一个回合，而且回执除了"不行"没有任何指向。

这里只做接线层面的最小事：按 (project, 门) 数次数，在 3 / 6 / 12 次时往回执后面
加一段可执行的替代面。不做的事：
- 不降级、不放行、不改任何拦截判据（拦不拦仍由 guard 决定）；
- 不跨进程记忆（重启清零）；
- 不按题目区分（门是同一道门，替代面也就那几条通用选项）。
"""
from __future__ import annotations

import threading

_HITS: dict[tuple[str, str], int] = {}
_LOCK = threading.Lock()
_THRESHOLDS = (3, 6, 12)

_FAMILY_TEXT = {
    "selfdata": "读平台/别人的本机数据",
    "sshbanner": "在 SSH 横幅还没出现时转发端口",
    "destructive": "对目标做破坏性写",
    "outofscope": "打到 scope 以外的地址",
    "spray": "口令喷洒",
}
_FAMILY_REDIRECT = {
    "selfdata": ("①要的是**自己工作区**里的文件就直接用相对路径读（那条路是放行的）；"
                 "②要的是平台状态（库里有什么、配置是什么）就用平台给的只读接口/接口自检，"
                 "不要 cat 库文件；③确实需要看本机环境时，只取与本题有关的那一项（如 `ss -lntp`），"
                 "并在 evidence 里写清为什么需要它"),
    "sshbanner": "先拿到横幅再开转发：`timeout 5 bash -c 'exec 3<>/dev/tcp/HOST/PORT; head -c 200 <&3'`，"
                 "横幅进了 evidence 之后再起隧道",
    "destructive": ("只读地确认破坏面就够交旗的场合，别真删；确实要写时先备份到自己的工作区，"
                    "并让命令只命中本题的路径"),
    "outofscope": "把地址换回 scope 里列出的那一项；要证明越界能通，先用只读请求并写进 evidence",
    "spray": "换成一个已知账号 + 少量口令的定向尝试，并把每次失败的原因归类",
}
_GENERIC_REDIRECT = ("①改成本地复刻（在自己工作区里跑同一逻辑，只读地验证假设）；"
                     "②换一个独立 oracle 复算同一条结论；"
                     "③把这个限制写进 evidence 后换攻击面 —— 不要在同一个门上再试")


def reset() -> None:
    with _LOCK:
        _HITS.clear()


def note(project_id, family, *, detail: str = "") -> str:
    """返回要追加到拦截回执后的提示；不到阈值返回空串。"""
    fam = str(family or "other")
    key = (str(project_id or ""), fam)
    with _LOCK:
        _HITS[key] = _HITS.get(key, 0) + 1
        n = _HITS[key]
    if n not in _THRESHOLDS:
        return ""
    name = _FAMILY_TEXT.get(fam, fam)
    redirect = _FAMILY_REDIRECT.get(fam, _GENERIC_REDIRECT)
    head = f"⚠ 同一道门（{name}）已经拦了 {n} 次"
    if detail:
        head += f"；最近一次：{detail[:120]}"
    return (f"{head}。这条路在这个环境里就是关的，再试第 {n + 1} 次也不会不同。换面：{redirect}。")


def counts() -> dict:
    """成绩单/体检用：每个门被拦了几次。"""
    with _LOCK:
        return {f"{fam}@{pid}": n for (pid, fam), n in _HITS.items() if n}
