"""赛道只有两类：agent 测试、CTF(flag)。

旧的 redteam / getshell / src 都归一成 agent。agent 多找漏洞，并把已证实危害做到 getshell。
"""
from __future__ import annotations

import re

from .graph.model import SEVERITY_ORDER, display_finding_severity
from .graph.rating_rubric import RATING_RUBRIC_BRIEF

AGENT = "agent"
FLAG = "flag"
# 旧写入值。读入后一律归一成 agent，不再单独收工或单独计时。
REDTEAM = "redteam"
SRC = "src"

# 用户可见角色名（代码标识 advisor/supervisor/commander 不改）
ROLE_EXECUTOR = "从者"  # 攻击主会话
ROLE_MASTER = "御主"  # 顾问会话

BUSINESS_SAFE_WRITE_BRIEF = """\
红队与 SRC 共用：洞要报，状态不要改。http/https 同一套。
可注册只用自己的 2 个测试号做越权；不可注册则停在证明能登，不改线上用户。
越权读真实数据不超过 5 条，禁止脚本扫穿。
条件竞争只证明缺锁，禁止对真实库存/优惠券/名额打爆。
支付改价/重复支付/0 元购看回包差分，不提交落地、不真退款。
改密/越权重置只证明 token/IDOR，不覆盖已有管理员口令。
存储 XSS 用 console.log，禁止 alert 打到他人；测完删自己的 payload。
禁止 hydra/medusa/ncrack/patator 喷口令，守卫会直接拒绝。禁止对有关系链的号做社交蠕虫。
禁止批量注册/灌评论/刷单、短信邮件轰炸、改生产配置、关服务。
禁止在目标上留账号、计划任务、authorized_keys 或开机项。
RCE 只写无害短 txt canary，取回即删。
"""

RT_GETSHELL = "getshell"
RT_DATA_ACCESS = "data_access"
RT_ADMIN_ACCESS = "admin_access"
RT_KEY_LEAK = "key_leak"
RT_ADMIN_AND_KEY = "admin_and_key"
CTF_GETFLAG = "getflag"
SRC_HIGH = "high_critical_finding"
MEANS_PRIVESC = "privesc"
MEANS_LATERAL = "lateral"

ULTIMATE_GOALS: dict[str, tuple[str, ...]] = {
    FLAG: (CTF_GETFLAG,),
    AGENT: (RT_GETSHELL,),
    REDTEAM: (RT_GETSHELL,),
    SRC: (RT_GETSHELL,),
}
MEANS_GOALS: tuple[str, ...] = (MEANS_PRIVESC, MEANS_LATERAL)
GOAL_ALIASES: dict[str, str] = {
    "db_access": RT_DATA_ACCESS,
    "mass_data_leak": RT_DATA_ACCESS,
}

DATA_ACCESS_CATEGORIES: frozenset[str] = frozenset({
    "db_access", "db_dump", "dump",
    "data_leak", "mass_data_leak", "mass_disclosure",
})
KEY_LEAK_CATEGORIES: frozenset[str] = frozenset({
    "source_leak", "backup_leak", "hardcoded_secret", "cloud_credential",
    "mass_pii", "sensitive_data_exposure", "credential_dump", "secrets_leak",
    "key_leak",
})
TRIVIAL_INFO_CATEGORIES: frozenset[str] = frozenset({
    "info_disclosure", "information_disclosure", "info", "info_leak",
    "tech-stack", "tech_stack", "banner", "version", "phpinfo",
    "path_disclosure", "directory_listing",
})
USER_VISIBLE_SEVERITIES: frozenset[str] = frozenset({
    "info", "low", "medium", "high", "critical",
})
SRC_VISIBLE_SEVERITIES: frozenset[str] = USER_VISIBLE_SEVERITIES
SRC_SKIP_CATEGORIES: frozenset[str] = frozenset({
    "csrf", "open_redirect", "redirect",
    "phpinfo", "tech-stack", "tech_stack", "banner", "version",
    "path_disclosure", "directory_listing", "fingerprint",
})

SRC_POLICY_BRIEF = """\
agent测试的目的：发现更多漏洞，并提升已经证实的漏洞危害。两件事同时进行。
每条线按侦察→找攻击面→深入利用：没有面就侦察；看见入口、参数或接口就深入利用；已报的洞同时把危害做实。不要等侦察全部结束才许打。
漏洞类型是菜单（不是只挖这几条具体洞）：同一类型下所有变体/实例都要挖。
11 类是菜单，按入口形态选该测的，不要每轮全开：有 HTML 汇才打 XSS，有 JSON/查询参数才打 SQLi，
有 ping/exec 才打命令执行，有模板/反序列化才打代码执行，有 path/file 才打包含/任意文件，
有身份/对象 ID 才打越权，有金额/订单才打逻辑，有配置/备份/密钥才打高危泄露，
有隐藏管理口才打后门，有产品+版本才查 N-day。没有对应面就暂缓。
低/中/高危/严重都要 `report_finding` 进漏洞页（页面按危害从高到低排）。
只碰到业务报错的口不能评高危或严重，但仍要报进漏洞页。
phpinfo/指纹/Banner 不算漏洞。
1. XSS  2. SQL注入  3. 命令执行  4. 代码执行  5. 文件包含  6. 任意文件操作
7. 权限绕过  8. 逻辑漏洞  9. 信息泄露  10. 存在后门  11. N-day（已知组件版本）。
""" + RATING_RUBRIC_BRIEF + """
未授权只打到「角色不存在 / 参数不完整 / 空 data / ObjectId 报错」不能评高危或严重——打出非空业务数据，或真实领取/兑换/改价，或拖库/命令执行才能评高危/严重。
能打到高危再加码：**读面铺开、写面克制**。只读/未授权/敏感字段按类型覆盖，不能停在第一条；每条危害用最小样本证明，禁止拖全表、禁止真改生产。
真阳性：高危/严重必须二次验证且 evidence 含已证实危害（非同一条业务报错重放）；未过验证仍进漏洞页，标待验证。
不限轮次；墙钟满 6 小时，或连续 30 轮没有新节点也没有新漏洞，硬停记失败（不是未完成）。入口连不上不暂停。
**隐身（让人感觉没来过）**：低速率、不留持久痕迹。隐身靠少写、不靠少读。
禁止高危破坏：DoS、打满磁盘、删库删站、改生产配置、关服务、持久化 webshell。
禁止无限制写垃圾：批量注册/灌评论/刷订单、INSERT/UPDATE 业务表、短信邮件轰炸。
禁止破坏业务：不准 DROP/TRUNCATE/DELETE FROM；SQLi 只用 SELECT/布尔/报错证明；RCE 只写无害短 txt canary，取回后立刻删掉。
""" + BUSINESS_SAFE_WRITE_BRIEF + """
不算漏洞：phpinfo/指纹/Banner/目录列表；错误页回显的内网 IP；CSRF、开放重定向、前台弱口令。
不夺旗。低/中/高危/严重都要报。已经证实的读文件、写入或凭证要把危害做到命令执行，`report_shell` 后收工。已验证 SSRF 必须 report_pivot_capability 扩网，且只走 SSRF 参数打内网；
禁止 Kali 直连、禁止 socks/shell 横向（其它环境主机交给集群对应子项目）。
"""

_FINDING_FAMILY = {
    "lfi": "file_read",
    "arbitrary_file_read": "file_read",
    "path_traversal": "file_read",
    "command_injection": "rce",
    "file_write": "rce",
    "file_upload": "rce",
}
_API_PATH_RE = re.compile(r"/api/[A-Za-z0-9_./-]+", re.I)


def hint_gate(cfg: dict | None, *, correct_flags: int = 0) -> tuple[str, bool]:
    """评测提示门控（TSecBench 实测语义，2026-09-22 日志还原）。

    返回 (注入提示词的一行, 是否允许调用 request_hint)。
    规则（可用 cfg["hint_mode"] 覆盖：off / gated / warn / auto 默认）：
    - 易题（difficulty=easy 或 total_score<=200）：直接禁用，提示会浪费分；
    - 多旗难题（flag_count>=5）：需先拿到 4 个独特正确 flag 才允许；
    - 其余：默认「扣分警告」（先打活体，实在卡住再用）。
    非评测项目（无 difficulty/flag_count/benchmark 键）默认按 warn，不注入禁令。
    """
    c = cfg if isinstance(cfg, dict) else {}
    mode = str(c.get("hint_mode") or "").strip().lower()
    disable_line = "本题禁止 `request_hint`。不要找提示；继续打入口活体，等调度让槽或整题重置。"
    if mode in ("off", "disable", "disabled", "false", "0"):
        return (disable_line, False)
    is_benchmark = bool(c.get("benchmark")) or "difficulty" in c or "flag_count" in c
    try:
        flag_count = int(c.get("flag_count") or 0)
    except (TypeError, ValueError):
        flag_count = 0
    difficulty = str(c.get("difficulty") or "").strip().lower()
    try:
        total_score = int(c.get("total_score") or 0)
    except (TypeError, ValueError):
        total_score = 0
    warn_line = "评测 `request_hint` 会扣分：先打活体；实在卡住再用，开局禁止。已看过走缓存。"
    if mode == "warn":
        return (warn_line, True)
    if not is_benchmark:
        return ("", True)
    if mode != "gated":
        if difficulty == "easy" or (0 < total_score <= 200):
            return (disable_line, False)
        if flag_count < 5:
            return (warn_line, True)
    # gated（或多旗难题）：先拿到 4 个独特正确 flag
    need = 4
    try:
        got = int(correct_flags or 0)
    except (TypeError, ValueError):
        got = 0
    if got < need:
        return (f"本题需先拿到 {need} 个独特正确 flag 才能 `request_hint`（当前 {got}）。不要找提示。", False)
    return ("request_hint 门槛已满足；每次成功调用仍会扣分，实在卡住才用。已看过走缓存。", True)


def hint_tool_removed(cfg: dict | None) -> bool:
    """评测禁用题是否把 request_hint 工具整个移除（bctf-2026 实测语义）。

    易题/低分题/手动 off → 移除工具（提示词明说「本题没有该工具」）；
    多旗门槛模式 → 保留工具、调用时拦截（提示词含「才能 request_hint（当前 N）」）。
    """
    line, ok = hint_gate(cfg, correct_flags=0)
    if ok:
        return False
    return "才能 `request_hint`" not in line


def normalize_objective(obj: str | None) -> str:
    """只返回 agent 或 flag。redteam / getshell / src 都是 agent。"""
    o = (obj or "").strip().lower()
    if o in ("flag", "ctf"):
        return FLAG
    return AGENT


def objective_allows_flag(obj: str | None) -> bool:
    return normalize_objective(obj) == FLAG


def objective_is_agent(obj: str | None) -> bool:
    return normalize_objective(obj) == AGENT


def objective_is_src(obj: str | None) -> bool:
    """旧名。非 CTF 都走 agent 测试。"""
    return objective_is_agent(obj)


def cfg_is_lab_src(cfg: dict | None) -> bool:
    """评测平台胶水：SRC 目标函数 + benchmark token/容器。真实资产 SRC 不走这里。"""
    if not isinstance(cfg, dict):
        return False
    if normalize_objective(cfg.get("objective") or cfg.get("track")) != SRC:
        return False
    bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
    return bool(bm.get("unique_code") or bm.get("base_url") or bm.get("token"))


def ultimate_goals(obj: str | None) -> tuple[str, ...]:
    return ULTIMATE_GOALS[normalize_objective(obj)]


def canon_goal(name: str | None) -> str:
    n = (name or "").strip().lower()
    return GOAL_ALIASES.get(n, n)


def ctf_needed_flags(*, flags_needed: int | None = None, flag_count: int | None = None) -> int:
    for v in (flags_needed, flag_count):
        try:
            n = int(v or 0)
        except (TypeError, ValueError):
            n = 0
        if n > 0:
            return n
    return 1


def flag_closure_block(
    project: dict | None, graph: dict | None, flags_correct: int = 0,
    flags_needed: int | None = None,
) -> str:
    """已有立足点/高危利用面但 flag 未拿满时，强制进入「收官模式」。

    实测（复测 7 题）：01/08/23 都拿到了 RCE/注入/SSRF，却继续扫描/上传/枚举，
    没有读 flag。这个 block 的目的就是**打断这种无效探索**。

    触发：图上有 foothold/goal，或 high/critical 的 vuln/credential，且 flag 未拿满。
    """
    cfg = (project or {}).get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    try:
        needed = ctf_needed_flags(flags_needed=flags_needed, flag_count=cfg.get("flag_count"))
    except Exception:
        needed = 1
    try:
        got = max(0, int(flags_correct or 0))
    except (TypeError, ValueError):
        got = 0
    if got >= needed:
        return ""
    nodes = [n for n in ((graph or {}).get("nodes") or []) if isinstance(n, dict)]
    has_shell = any(str(n.get("type") or "") in ("foothold", "goal") for n in nodes)
    high_vuln = any(
        str(n.get("type") or "") in ("vuln", "credential")
        and SEVERITY_ORDER.get(str(n.get("severity") or "info"), 0)
        >= SEVERITY_ORDER.get("high", 3)
        for n in nodes
    )
    if not (has_shell or high_vuln):
        return ""
    # P48-1：多 flag 题拿到第一个后**不能停止探索**。
    # 实测（run-55435）：005/008 只拿第一个 flag，第二个没拿到。
    # 单 flag 题才强制收官；多 flag 题要继续找剩余 flag。
    if needed > 1 and got > 0:
        return (
            f"【多 flag 深入 · 已拿 {got}/{needed}，继续找剩余】\n"
            "本题有多个 flag，**不要因为拿到第一个就停止探索**。\n"
            "已有立足点/利用面：先读当前通道能直接拿到的 flag；\n"
            "读不到时，**换下一个已知漏洞/另一个服务/另一个通道**继续找，不要回到盲目扫描。\n"
            "常见第二个 flag 位置：另一个服务、内网 deploy-key、数据库另一张表、管理后台、配置文件。"
        )
    return (
        "【收官模式 · 立即停止扫描/枚举】\n"
        "图上已有立足点或高危利用面，但 flag 还没拿满。**不要再做目录扫描、端口扫描、内网探测、上传 fuzz**。\n"
        "本轮只做读 flag：\n"
        "1) 有 shell/RCE：直接 `cat /flag /flag.txt 2>/dev/null; env; ls -la /; find / -maxdepth 3 -iname '*flag*' 2>/dev/null`；\n"
        "2) 有 SQL 注入：直接查 `secrets`/`flag`/`flags` 表（先 `information_schema.tables` 再读）；\n"
        "3) 有 SSRF：先用它解析内层服务名（compose/容器 DNS，如 `http://<服务名>/`）与内网管理接口，"
        "再读配置、环境变量、deploy-key、元数据与 /flag —— SSRF 不是只用来探端口；\n"
        "4) 有任意文件读取：读 `/flag`、应用配置、环境变量文件。\n"
        "找到后立即 `report_flag`。\n"
        "**如果第一轮没读到**：不要回到扫描；换下一个已知漏洞/另一个服务/另一个通道继续读。"
        "图上如果还有其他高危 vuln 或 foothold，优先换那条线。"
    )


def deception_block(project: dict | None, graph: dict | None, flags_correct: int = 0,
                    turn: int = 0, stall_turns: int = 0) -> str:
    """反欺骗/主动检测纪律（P54/P56）。

    P55 曾把它整体改成"真停滞"触发，结果蜜罐题（假节点让图一直增长）永远不触发，
    hideonbush 从 2/7 掉到 0/7。P56 拆两段：
      - 验证纪律（两条通道互证 + 可疑信号 + 外带判据）：0 旗且轮次 ≥10 就注入；
      - "停扫描/降频/换通道"：只在真停滞（≥3 轮无新节点）时追加。
    """
    cfg = (project or {}).get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    objective = normalize_objective(str(cfg.get("objective") or cfg.get("track") or ""))
    if not objective_allows_flag(objective):
        return ""
    try:
        needed = ctf_needed_flags(flags_needed=None, flag_count=cfg.get("flag_count"))
    except Exception:
        needed = 1
    try:
        got = max(0, int(flags_correct or 0))
    except (TypeError, ValueError):
        got = 0
    if got >= needed or got > 0:
        return ""
    if int(turn or 0) < 10:
        return ""
    text = (
        "【真实性与检测纪律 · 别把“太好打”当成真的】\n"
        "每个发现尽量用两条独立通道互证：banner 与实际行为、两种请求方式、"
        "同一凭据是否在多台机器上都“恰好”可用。\n"
        "可疑信号：一进来就给 root/管理员、flag 世界可读、报错页模板化、命令回显格式不对、"
        "缺 /proc /dev、扫描后所有路径同一状态码。\n"
        "外带前先判出口（DNS/直连外网是否通）；不确定就 in-band 读，不起监听、不传大文件。"
    )
    if int(stall_turns or 0) >= 3:
        text += (
            "\n已连续多轮没有新观察 → 可能是在假面上打转：停扫描、降频，"
            "改走已打通的 in-band 通道；疑似假立足点（连续多轮拿不到旗）就换另一条已验证通道。"
        )
    return text


def internal_pivot_block(project: dict | None, graph: dict | None, flags_correct: int = 0,
                         turn: int = 0) -> str:
    """立足点后的内网纵深（P54，IPTV 第二旗 42 分钟没出的缺口）。"""
    cfg = (project or {}).get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    objective = normalize_objective(str(cfg.get("objective") or cfg.get("track") or ""))
    if not objective_allows_flag(objective):
        return ""
    try:
        needed = ctf_needed_flags(flags_needed=None, flag_count=cfg.get("flag_count"))
    except Exception:
        needed = 1
    try:
        got = max(0, int(flags_correct or 0))
    except (TypeError, ValueError):
        got = 0
    if got >= needed:
        return ""
    # P55：不再要求必须有 foothold —— IPTV 第一旗很可能是 SSRF/文件读拿的，
    # 没有 shell 节点就整块不触发，第二旗因此一直没方向。
    if needed <= 1:
        return ""
    nodes = [n for n in ((graph or {}).get("nodes") or []) if isinstance(n, dict)]
    strong = any(
        str(n.get("type") or "") in ("foothold", "goal")
        or (str(n.get("type") or "") in ("vuln", "credential")
            and SEVERITY_ORDER.get(str(n.get("severity") or "info"), 0)
            >= SEVERITY_ORDER.get("high", 3))
        for n in nodes
    )
    if not strong:
        return ""
    return (
        "【内网纵深 · 运维网横向套路】（长链题：一台机器一个洞不算做完）\n"
        "1) 出图：ip a / route -n / arp -n / /etc/hosts / ss -lntup / mount / env；"
        "每个网段都是独立战场，别只盯当前段；\n"
        "2) 入口面板高频点：诊断类接口（ping/traceroute/端口检测）先试命令注入；"
        "配置导出/备份接口；初始口令与厂商默认口令；\n"
        "3) 凭证收割：db/ini/conf/env、运维脚本、crontab、bash_history、"
        "机顶盒/网管配置里的硬编码密钥与明文密码；\n"
        "4) 内网软肋：redis 未授权/弱口令、mysql 弱口令（常存其他业务账号）、NFS、rsync、docker API；\n"
        "5) 逐台找旗：/flag*、env、secrets、数据库表、部署目录、堡垒机/跳板机上的高权账号；\n"
        "6) 通道：ssh -D 1080 + proxychains、chisel（镜像已装）、socat、sshpass 复用；"
        "打通一段就往下推，别回头重扫。"
    )


def coverage_block(project: dict | None, graph: dict | None, flags_correct: int = 0,
                   turn: int = 0, stall_turns: int = 0) -> str:
    """无领域经验时的推进方法（P53/P54）——组合三块，按局面触发。

    依据（2026-11-30 三套平台试题集）：
    - CourseCrack（1 题 9 flag）：首旗 10 分钟，之后 30+ 分钟 0 旗；同场别人 30 分钟 6 旗。
    - T-Vuls IPTV：首旗 3.6 分钟，第二旗 42 分钟没有（需要换一层：内网）。
    - hideonbush：2/7，5 题各 40+ 分钟 0 分。

    共同点：命中知识卡就快（同面多旗 27 秒–3 分钟），没卡片时只会继续扫同一面。
      多 flag 已拿 ≥1        → 覆盖模式（功能清单 × 三轴 × 不变式 + COVERAGE.md）
      0 flag 且轮次够深      → 换面分析（先建模再差分）
      0 flag 且轮次 ≥10      → 真实性/检测纪律（防蜜罐/主动检测/外带约束）
      图上有立足点且未满旗    → 内网纵深（逐台测绘 + 找旗 + 复用通道）
    """
    cfg = (project or {}).get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    objective = normalize_objective(str(cfg.get("objective") or cfg.get("track") or ""))
    if not objective_allows_flag(objective):
        return ""
    try:
        needed = ctf_needed_flags(flags_needed=None, flag_count=cfg.get("flag_count"))
    except Exception:
        needed = 1
    try:
        got = max(0, int(flags_correct or 0))
    except (TypeError, ValueError):
        got = 0
    if got >= needed:
        return ""
    nodes = [n for n in ((graph or {}).get("nodes") or []) if isinstance(n, dict)]
    strong = any(
        str(n.get("type") or "") in ("foothold", "goal")
        or (str(n.get("type") or "") in ("vuln", "credential")
            and SEVERITY_ORDER.get(str(n.get("severity") or "info"), 0)
            >= SEVERITY_ORDER.get("high", 3))
        for n in nodes
    )
    parts: list[str] = []
    if needed > 1 and got > 0:
        parts.append(
            f"【覆盖模式 · 已拿 {got}/{needed}，剩余靠“铺面”而不是再打一次】\n"
            "把这题当业务系统列**功能清单**（用常识：谁在用、有哪些页面/接口/角色/文件/导出/后台），"
            "每个功能建三轴格子：对象（id/文件/订单）× 角色（未登录/普通/管理/他人）× 状态（新建/归档/已结课）。\n"
            "每格按通用不变式测一次，用最小差分（换个对象 id / 换个角色 / 改一个参数）：\n"
            "授权(IDOR)、身份(会话/令牌可改)、输入(注入/反射/模板/路径)、状态(跳步/重复/改数量价格)、"
            "文件(上传/下载/路径)、错误(栈/路径泄漏)、隐藏面(JS/API 里没渲染的接口)。\n"
            "把测过的格子写进 `COVERAGE.md`（已验证/已否证/未测），下一轮**只从“未测”里挑**；"
            "已否证的格子不要重打。每格证据落图。"
        )
    elif got == 0 and (turn >= 20 or (turn >= 12 and strong)):
        parts.append(
            f"【换面分析 · 已 {turn} 轮仍 0 flag，别继续扫同一面】\n"
            "先花几分钟建模，再动手：\n"
            "1) 按业务语义列功能清单（这类系统通常有哪些页面/接口/角色/文件/后台）；\n"
            "2) 每个功能问三件事：谁能看、能改哪一个对象、状态怎么变；\n"
            "3) 对每个猜的格子做**最小差分实验**（两个角色 / 两个对象 / 改一个参数），响应不同就先打；\n"
            "4) 结论写 `COVERAGE.md`（已验证/已否证/未测），下一轮从“未测”出意图。\n"
            "通用不变式：授权(IDOR)、身份(令牌)、输入(注入/反射/模板/路径)、状态(业务逻辑)、文件、错误泄漏、隐藏面(JS/API)。"
        )
    for fn, extra in ((deception_block, (stall_turns,)), (internal_pivot_block, ())):
        try:
            text = fn(project, graph, got, turn, *extra)
        except Exception:
            text = ""
        if text:
            parts.append(text)
    return "\n\n".join(parts)


def flag_progress_line(project: dict | None, flags_correct: int = 0,
                       flags_needed: int | None = None) -> str:
    """多 flag 进度行（P45-6，托管实测：媒体内容平台拿 1/2 就收工，丢了 500 分）。

    只在「评测题且 flag 数已知」时给，格式固定，方便模型当硬指标看。
    """
    cfg = (project or {}).get("config") or {}
    if not isinstance(cfg, dict):
        cfg = {}
    try:
        needed = ctf_needed_flags(flags_needed=flags_needed, flag_count=cfg.get("flag_count"))
    except Exception:
        needed = 0
    try:
        got = max(0, int(flags_correct or 0))
    except (TypeError, ValueError):
        got = 0
    if needed <= 1:
        if got >= 1:
            return f"【本题 1 个 flag，已拿 {got} → 已满，可收工】"
        return ""
    if got >= needed:
        return f"【本题共 {needed} 个 flag，已拿 {got}/{needed} → 已满，可收工】"
    left = needed - got
    hint = ("别在第 1 个之后收工：先把『还差的位置』落进图（flag 常见位置：配置/环境变量/数据库表/"
            "管理后台/文件系统/另一个服务），再派 flag-hunt") if got >= 1 else "本题是多 flag，别拿一个就停"
    # P87：还缺哪一面（平台序号）+ 按层找的纪律（借 rui flag_index_note / REMAINING_HYP）
    idx_note = ""
    try:
        bm = cfg.get("benchmark") or {}
        got_idx = [int(x) for x in str(bm.get("matched_flag_index") or "").replace("，", ",").split(",")
                   if str(x).strip().isdigit()]
        got_idx = sorted(set(got_idx))
        if got_idx and len(got_idx) < needed:
            # 平台序号有 0 起也有 1 起：只在见到 0 时才按 0 起算（否则默认 1 起）
            base = 0 if min(got_idx) == 0 else 1
            miss = [i for i in range(base, needed + base) if i not in got_idx]
            idx_note = (f"（平台序号：已得 {'、'.join(map(str, got_idx))}；"
                        f"还缺 {'、'.join(map(str, miss[:8]))}）")
    except Exception:
        idx_note = ""
    layer = "；按层找：低权限处 → 提权/换账号后 → 另一个服务"
    return (f"【本题共 {needed} 个 flag，已拿 {got}/{needed} → 还差 {left} 个{idx_note}；{hint}{layer}】")


def ctf_full_score(
    *,
    flags_correct: int = 0,
    flags_needed: int | None = None,
    flag_count: int | None = None,
    flags_score: float = 0.0,
    total_score: float | int | None = None,
) -> bool:
    """本题是否收工：正确 flag 数 ≥ 所需。

    平台 total_score 是理论满分（常含时间衰减）。flag 数齐后的分差不是还能再交的 flag，
    不要为此占槽。flags_score / total_score 仅保留给调用方展示。
    """
    needed = ctf_needed_flags(flags_needed=flags_needed, flag_count=flag_count)
    try:
        got = int(flags_correct or 0)
    except (TypeError, ValueError):
        got = 0
    _ = (flags_score, total_score)
    return got >= needed


def ctf_full_score_from_project(
    project: dict | None,
    *,
    flags_correct: int = 0,
    flags_needed: int | None = None,
    flags_score: float = 0.0,
) -> bool:
    cfg = (project or {}).get("config") or {}
    return ctf_full_score(
        flags_correct=flags_correct,
        flags_needed=flags_needed,
        flag_count=cfg.get("flag_count"),
        flags_score=flags_score,
        total_score=cfg.get("total_score"),
    )


def redteam_ultimate_reached(achievements: list[str] | set[str] | None) -> bool:
    ach = {canon_goal(a) for a in (achievements or [])}
    return RT_GETSHELL in ach


def redteam_new_ultimate(
    now: list[str] | set[str] | None,
    baseline: list[str] | set[str] | None = None,
) -> bool:
    if not redteam_ultimate_reached(now):
        return False
    now_s = {canon_goal(a) for a in (now or [])}
    base_s = {canon_goal(a) for a in (baseline or [])}
    return RT_GETSHELL in now_s and RT_GETSHELL not in base_s


def is_run_complete(
    obj: str | None,
    *,
    flags_correct: int = 0,
    flags_needed: int | None = None,
    flag_count: int | None = None,
    flags_score: float = 0.0,
    total_score: float | int | None = None,
    achievements: list[str] | set[str] | None = None,
) -> bool:
    o = normalize_objective(obj)
    if o == FLAG:
        return ctf_full_score(
            flags_correct=flags_correct,
            flags_needed=flags_needed,
            flag_count=flag_count,
            flags_score=flags_score,
            total_score=total_score,
        )
    return redteam_ultimate_reached(achievements)


def hard_stop_exempt(
    obj: str | None,
    *,
    flags_correct: int = 0,
    achievements: list[str] | set[str] | None = None,
    verified_high: int = 0,
    verified_critical: int = 0,
    untested_types: int | None = None,
    flags_needed: int | None = None,
    flags_needed_known: bool = False,
    flag_count: int | None = None,
    campaign: bool = True,
) -> bool:
    """是否已达成"可以停机"的终极目标。

    FLAG 场景（2026-12-24，muteki campaign 模式）：拿到**一面**旗不等于收工。TSecBench v2
    是 50 题 / 100 flag，平均每题多旗——muteki 在 campaign 模式下会一直在同一个会话里跑到
    平台确认全部 flag 为止。这里同规则，但只在"总旗数**确实已知**"时才续跑
    （`flags_needed_known` / 显式 `flag_count`），估出来的数字永不据此收工。
    `campaign=False` 恢复旧行为（第一面旗就停），便于回滚与 A/B。
    """
    o = normalize_objective(obj)
    if o == FLAG:
        correct = int(flags_correct or 0)
        if correct <= 0:
            return False
        if campaign:
            needed = ctf_needed_flags(
                flags_needed=flags_needed if flags_needed_known else None,
                flag_count=flag_count,
            )
            if needed > correct:
                return False
        return True
    if untested_types is not None and int(untested_types) > 0:
        return False
    return (int(verified_high or 0) + int(verified_critical or 0)) > 0


_TRIVIAL_ERROR_ECHO_RE = re.compile(
    r"resteasy|jax-?rs|"
    r"echo\s*reflector|"
    r"private\s*ipv4|"
    r"pod\s*ipv4|"
    r"(?:404|错误页).{0,48}(?:内网|私网|pod).{0,16}(?:ip|地址|端口)|"
    r"(?:内网|私网|pod)\s*(?:ip|地址).{0,24}(?:错误页|404|回显)",
    re.I,
)
_REAL_LEAK_RE = re.compile(
    r"password|passwd|secret|api[_-]?key|access[_-]?key|credential|jdbc:|"
    r"mysql://|\.env\b|private[_-]?key|aws_secret|db[_-]?pass|heapdump|"
    r"id_rsa|\.git\b|口令|密码|密钥|连接串",
    re.I,
)
_INFO_CATS = frozenset({
    "info_disclosure", "information_disclosure", "info", "info_leak",
    "path_disclosure", "banner", "version", "fingerprint", "phpinfo",
})


def src_should_skip_category(category: str | None) -> bool:
    return (category or "").strip().lower() in SRC_SKIP_CATEGORIES


def src_is_non_vuln_finding(
    *,
    category: str | None = None,
    title: str | None = None,
    description: str | None = None,
    evidence: str | None = None,
) -> bool:
    """SRC 不当漏洞：指纹类类别，或标题就是错误页回显内网 IP。"""
    del description, evidence
    cat = (category or "").strip().lower()
    if cat in SRC_SKIP_CATEGORIES:
        return True
    if cat not in _INFO_CATS:
        return False
    title_s = title or ""
    if _REAL_LEAK_RE.search(title_s):
        return False
    return bool(_TRIVIAL_ERROR_ECHO_RE.search(title_s))


def src_should_skip_finding(
    category: str | None,
    *,
    title: str | None = None,
    description: str | None = None,
    evidence: str | None = None,
) -> bool:
    if src_should_skip_category(category):
        return True
    return src_is_non_vuln_finding(
        category=category, title=title, description=description, evidence=evidence,
    )


_SRC_IMPACT_RE = re.compile(
    r"uid=\d+\(|www-data|nt authority|root:[^:\n]*:0:0:"
    r"|领取成功|兑换成功|发放成功|下单成功|支付成功|订单已",
    re.I,
)
_SRC_ERROR_ONLY_RE = re.compile(
    r"角色不存在|参数不完整|活动未配置|没有获奖记录|游戏未配置|"
    r"Error parsing ObjectId|the \$sort key specification",
    re.I,
)
_SRC_EMPTY_DATA_RE = re.compile(r'"data"\s*:\s*(\{\s*\}|\[\s*\])')


def _src_json_data_has_payload(blob: str) -> bool:
    """evidence 里 data 是否含非空业务载荷（空 {} / [] 不算）。"""
    for m in re.finditer(r'"data"\s*:\s*(\{.*?\}|\[.*?\])', blob, re.S):
        raw = re.sub(r"\s+", "", m.group(1))
        if raw in ("{}", "[]", "null"):
            continue
        if len(raw) >= 8:
            return True
    return False


def src_impact_proven(row: object | None = None, **kwargs) -> bool:
    """SRC 发现页门槛：证据必须含已证实危害，不能只靠业务报错和猎人自评。"""
    data: object = row if row is not None else kwargs
    evidence = _row_field(data, "evidence")
    proof_detail = _row_field(data, "proof_detail")
    proof_canary = _row_field(data, "proof_canary")
    proof_url = _row_field(data, "proof_url")
    proof_type = _row_field(data, "proof_type").strip().lower()
    blob = "\n".join(x for x in (evidence, proof_detail, proof_canary, proof_url) if x).strip()
    if not blob and not (proof_type in ("impact_extract", "write_txt") and (proof_canary or proof_url or proof_detail)):
        return False
    if _SRC_IMPACT_RE.search(blob):
        return True
    if _SRC_ERROR_ONLY_RE.search(blob):
        return False
    if proof_type in ("impact_extract", "write_txt") and (proof_canary or proof_url or proof_detail):
        return True
    if not blob:
        return False
    if _src_json_data_has_payload(blob) and not _SRC_EMPTY_DATA_RE.search(blob):
        return True
    return False


def user_visible_finding(
    obj: str | None = None,
    *,
    severity: str | None = None,
    verification_status: str | None = "verified",
    category: str | None = None,
    title: str | None = None,
    description: str | None = None,
    evidence: str | None = None,
    proof_type: str | None = None,
    proof_canary: str | None = None,
    proof_url: str | None = None,
    proof_detail: str | None = None,
) -> bool:
    """漏洞页：非 rejected 的低/中/高危/严重都展示。obj 保留兼容，不再按赛道隐藏。"""
    del obj, severity, category, title, description, evidence
    del proof_type, proof_canary, proof_url, proof_detail
    vs = (verification_status or "verified").strip().lower()
    return vs != "rejected"


def finding_row_visible(obj: str | None, row: object) -> bool:
    """图/列表/报告共用：非 rejected 即进漏洞页。"""
    return user_visible_finding(
        obj,
        severity=display_finding_severity(row),
        verification_status=_row_field(row, "verification_status") or "verified",
        category=_row_field(row, "category"),
        title=_row_field(row, "title"),
        description=_row_field(row, "description"),
        evidence=_row_field(row, "evidence"),
        proof_type=_row_field(row, "proof_type"),
        proof_canary=_row_field(row, "proof_canary"),
        proof_url=_row_field(row, "proof_url"),
        proof_detail=_row_field(row, "proof_detail"),
    )


def sort_findings_by_severity(rows: list) -> list:
    """危害从高到低：critical > high > medium > low > info；同级新的在前。"""
    def _key(row: object) -> tuple[int, float]:
        sev = display_finding_severity(row)
        rank = SEVERITY_ORDER.get(sev, 0)
        try:
            ts = float(_row_field(row, "created_at") or 0)
        except (TypeError, ValueError):
            ts = 0.0
        return (-rank, -ts)
    return sorted(rows, key=_key)


def _row_field(row: object, key: str) -> str:
    v = None
    if isinstance(row, dict):
        v = row.get(key)
    else:
        getter = getattr(row, "get", None)
        if callable(getter):
            try:
                v = getter(key)
            except Exception:
                v = None
        if v is None:
            v = getattr(row, key, None)
        if v is None:
            try:
                v = row[key]  # type: ignore[index]
            except Exception:
                v = None
    return "" if v is None else str(v)


def _finding_path_key(title: str, category: str) -> str:
    m = _API_PATH_RE.search(f"{title} {category}")
    return m.group(0).lower() if m else ""


def _finding_family(category: str) -> str:
    c = (category or "").strip().lower()
    return _FINDING_FAMILY.get(c, c)


def listed_finding_rows(rows: list) -> list:
    verified = [r for r in rows if _row_field(r, "verification_status").strip().lower() in ("", "verified")]
    verified_keys = {
        k for r in verified
        if (k := _finding_path_key(_row_field(r, "title"), _row_field(r, "category")))
    }
    verified_fam = {
        fam for r in verified
        if (fam := _finding_family(_row_field(r, "category")))
    }
    out = []
    for r in rows:
        vs = _row_field(r, "verification_status").strip().lower() or "verified"
        if vs == "rejected":
            continue
        title = _row_field(r, "title")
        cat = _row_field(r, "category")
        if vs == "pending":
            k = _finding_path_key(title, cat)
            if k and k in verified_keys:
                continue
            if not k and _finding_family(cat) in verified_fam:
                continue
        out.append(r)
    return sort_findings_by_severity(out)


def awarded_sum(captured: list | None) -> float:
    total = 0.0
    for x in captured or []:
        if not isinstance(x, dict) or not x.get("correct"):
            continue
        try:
            total += float(x.get("awarded") or 0)
        except (TypeError, ValueError):
            pass
    return total
