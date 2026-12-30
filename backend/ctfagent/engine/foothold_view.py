"""立足点内网视角：拿到远端执行权之后，先在那个壳上看一眼内网。

依据（T-Vuls 12-30 那轮，10 题 / 52 分钟）：媒体内容平台综合渗透（2 旗）前 10 分钟
走得非常顺 —— 入口指纹 → `/baixiu/` 后台 → 后台头像接口报错/UNION 注入 → **users 表
明文口令** → 后台登录 200 → `media.php` 扩展名大小写绕过上传 PHP Webshell（`?cmd=` 可用）。
4.3 分钟那次 UNION 顺手把 DB 用户串也读出来了：库不在本机，在 `192.168.100.x`
（题面第二旗要的正是"内网服务 + 应用版本链路"）。

然后这道题就再没拿到回合。抓到的 50/124 步里：

- `ip a` / `ip route` = **0 次**
- `ss -lntp` / `netstat -lnt` = **0 次**
- 对那个内网地址的任何请求 = **0 次**（它在日志里出现 4 次，全是推断，没有一次变成动作）

壳已经在手上（进可攻内网），却一次都没用它看过内网 —— 第二阶段的入口（邻机、监听端口、
后端库、配置文件里的内网地址）本来就在这四条命令的输出里。

全仓另一件相邻的东西是 `engine/intranet_reach.py`，但它是**闸**：没有 SSRF/shell/隧道
就不许从本机直连内网。它拦的是"乱打"，接不住"有了立足点却不用"。

这里只做接线层面的最小事：在工具输出里看到**远端执行权的迹象**（`uid=N(user)`，且
要么 N≠0、要么这一发本身就是经 URL/`?cmd=` 打过去的）时，如果这个项目里**还没有任何
一条命令做过内网视角**，就在输出后面加一段提示，让它把四条命令跑一發。不做的事：

- 不拦、不改请求、不改返回内容（提示只是字符串）；
- 不判断"该不该有内网"（有些壳直接出旗，所以只提示一次方向）；
- 不要求必须用某一条命令（`ip`/`ss`/`netstat`/`/etc/hosts`/`arp` 任一都算看过）；
- 不跨进程记忆（重启清零）；命中 cookie 缓存/被守卫挡掉的结果不会走到这里。
"""
from __future__ import annotations

import re
import threading

_LOCK = threading.Lock()
# project -> {"foothold": bool, "viewed": bool, "uid": str, "nudged": bool}
_SEEN: dict[str, dict] = {}

# 远端执行权的迹象：id/whoami 一类输出的 `uid=33(www-data)`。
_UID_RE = re.compile(r"\buid=(\d+)\(([\w.@-]+)\)", re.I)
# 只有这些账号名才算"站在别人的机器上"（本机 `id` 在演示环境里是 uid=1001(user)、
# 在容器里常见 uid=0(root)，两者都不是可信信号 —— 这一条是被本地演示打回来补的）。
_REMOTE_USERS = frozenset({
    "www-data", "www_data", "apache", "apache2", "nginx", "httpd", "nobody",
    "tomcat", "php-fpm", "phpfp", "daemon1", "iis", "w3wp", "iusr", "svc_web",
})
# 这一发是不是经远程入口打出去的（URL 里的命令参数 / 一句话木马痕迹）。
_REMOTE_CALL_RE = re.compile(
    r"\?cmd=|&cmd=|cmd=|exec=|system\s*\(|\bshell=|webshell|\bbin/(?:ba)?sh\b",
    re.I,
)
# 内网视角：看一眼自己站在哪、能去哪。
_VIEW_RE = re.compile(
    r"\bip\s+(?:-\S+\s+)*(?:a|addr|address|route|r|neigh|n)\b"
    r"|\bss\s+\S*l\S*\b"
    r"|\bnetstat\s+\S*l\S*\b"
    r"|\bcat\s+/etc/hosts\b"
    r"|\barp\s+-[an]\b"
    r"|\bifconfig\b"
    r"|\broute\s+-n\b",
    re.I,
)


def reset() -> None:
    """清空记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def is_view(blob: str) -> bool:
    """这段命令是不是在做内网视角。"""
    return bool(_VIEW_RE.search(str(blob or "")))


def foot_uid(text: str, command: str = "") -> str:
    """从输出里取"远端执行权住了哪个用户"；取不到返回空串。

    判据只有两条，任一成立才算：
    - 账号名是 Web/中间件服务账号（`www-data`/`apache`/`nginx`/`nobody`…）；
    - 这一发本身就是经 URL / `?cmd=` / `system()` 打出去的。
    本机 `id`（`uid=1001(user)` / `uid=0(root)`）两条都不占，因此不会误报 ——
    这一条是本地演示先打回来过才补上的。
    """
    blob = str(text or "")
    cmd = str(command or "")
    remote_call = bool(_REMOTE_CALL_RE.search(cmd))
    for m in _UID_RE.finditer(blob):
        uid, user = m.group(1), m.group(2).lower()
        if user in _REMOTE_USERS:
            return uid
        if remote_call:
            return uid
    return ""


def observe(project_id, *, text: str = "", command: str = "") -> str:
    """记一发，必要时返回提示；不需要提示时返回空串。

    `command` 是这一发本身（命令或 `http METHOD url`），用来识别内网视角 /
    远程调用；`text` 是工具输出（stdout+stderr 或响应体）。
    """
    pid = str(project_id or "")
    with _LOCK:
        rec = _SEEN.setdefault(
            pid, {"foothold": False, "viewed": False, "uid": "", "nudged": False}
        )
        if is_view(command):
            rec["viewed"] = True
            return ""
        uid = foot_uid(text, command)
        if not uid:
            return ""
        rec["foothold"] = True
        if not rec["uid"]:
            rec["uid"] = uid
        if rec["viewed"] or rec["nudged"]:
            return ""
        rec["nudged"] = True
        shown = rec["uid"]
    return nudge_text(shown)


def nudge_text(uid: str) -> str:
    """提示正文（纯字符串，可单独测）。"""
    who = f"uid={uid}" if uid else "非 root"
    return (
        f"⏱ 立足点视角：这一发已经拿到远端执行权（{who}），"
        "但这一轮还没在任何立足点上做过一次内网视角。"
        "别在当前页面上继续换写法了，先在拿到的那个壳/会话上跑一发：\n"
        "`ip a; ip route; ss -lntp; cat /etc/hosts`（没有 ip/ss 就用 `ifconfig; netstat -lnt; arp -a`）。\n"
        "再从应用配置/环境变量里把内网地址挖出来（数据库 host、上游 proxy_pass、redis/mq/管理端）——"
        "第二阶段的入口就在这四条输出里，找到一条就立刻从那台立足点上去打，不要从攻机直连。"
    )


def stats() -> dict:
    """成绩单用：哪些项目拿到过执行权、有没有看内网。"""
    with _LOCK:
        return {
            pid: {
                "foothold": rec["foothold"],
                "uid": rec["uid"],
                "viewed": rec["viewed"],
                "nudged": rec["nudged"],
            }
            for pid, rec in _SEEN.items()
            if rec["foothold"] or rec["viewed"]
        }
