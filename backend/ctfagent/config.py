"""全局配置。环境变量前缀 CTF_AGENT_。"""
from __future__ import annotations

import os
from pathlib import Path

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .llm_gateway import (
    apply_llm_gateway,
    apply_platform_env_aliases,
    gateway_enabled,
)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
REPO_ROOT = BASE_DIR.parent

# 真实默认 stall 升级链。provider 与模型必须原子使用，不能拿控制台其它
# provider 去承载 deepseek-reasoner；模型定义由 agents.pi_runtime 统一补齐。
DEFAULT_MODEL_PROVIDER = "deepseek"
DEFAULT_MODEL_CHAIN = ("deepseek-flash", "deepseek-reasoner")

# 大模型直连的 httpx 客户端：托管/平台网关必须 trust_env=False（环境里的
# HTTP(S)_PROXY 会把白名单网关流量劫持到代理，破出平台出口 scope）；非托管
# 本地部署默认尊重代理环境变量，公司网/本机 Clash 才能连上模型。
PI_TRUST_ENV_DEFAULT = True

# 平台托管注入 BENCHMARK_*（无前缀）；必须在 Settings() 之前别名。
apply_platform_env_aliases()


def _load_dotenv_into_environ() -> list[str]:
    """把仓库根 `.env` 里的**无前缀**变量注入 os.environ（2026-11-17 修复）。

    为什么必须单独做：`SettingsConfigDict(env_file=".env")` 只会把 `.env`
    喂给 pydantic 字段，且受 `env_prefix="CTF_AGENT_"` 约束 ——
    `DEEPSEEK_API_KEY` 这类**无前缀**变量**不会**进 `os.environ`。
    而 `pi_runtime.py` 恰恰是从 `os.environ.get("DEEPSEEK_API_KEY")` 取密钥，
    `pi-models.json` 里的 `$DEEPSEEK_API_KEY` 也是靠环境展开。
    结果：用户在 `.env` 填了 key 却依然报"未配置大模型密钥"（真实踩坑）。

    这里只补**无前缀且尚未在环境中设置**的键，已存在的环境变量优先级更高
    （命令行/systemd 注入仍可覆盖 `.env`）。
    """
    injected: list[str] = []
    path = REPO_ROOT / ".env"
    if not path.is_file():
        return injected
    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _, value = line.partition("=")
            name = name.strip()
            value = value.strip().strip('"').strip("'")
            if not name or not value or name.startswith("CTF_AGENT_"):
                continue          # 带前缀的交给 pydantic 自己读
            cur = os.environ.get(name)
            if cur is not None and cur.strip():
                continue          # 非空的环境变量优先（systemd/命令行注入）
            # 环境变量存在但为空 → 视为占位（systemd EnvironmentFile 的空值
            # 挡住 .env 真值的真实踩坑：DEEPSEEK_API_KEY="" 让密钥永远"未配置"）
            os.environ[name] = value
            injected.append(name)
    except OSError:
        pass
    return injected


_DOTENV_INJECTED = _load_dotenv_into_environ()
if _DOTENV_INJECTED:
    print("[config] 从 .env 注入环境变量: " + ", ".join(_DOTENV_INJECTED))

if gateway_enabled():
    _gw = apply_llm_gateway()
    if _gw:
        print("[config] LLM API 已改写为 tsecbench 网关: " + ", ".join(sorted(_gw)))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CTF_AGENT_", env_file=".env", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 2333
    frontend_port: int = 2334

    data_dir: Path = DATA_DIR
    db_path: Path = DATA_DIR / "ctfagent.db"
    workspaces_dir: Path = DATA_DIR / "workspaces"
    loot_dir: Path = DATA_DIR / "loot"
    reports_dir: Path = DATA_DIR / "reports"

    max_redteam_concurrency: int = 5           # 红队/SRC 默认同时猎数；上限 20，与 CTF 互不占槽
    max_redteam_concurrency_cap: int = 20
    max_ctf_concurrency: int = 3               # CTF 默认同时猎数；上限 20，不是 3
    max_ctf_concurrency_cap: int = 20
    max_project_concurrency: int = 5           # 旧名，等同红队默认
    max_project_concurrency_cap: int = 20
    max_concurrency: int = 8                  # 默认展示：红队 5 + CTF 3 项目槽
    max_concurrency_cap: int = 40             # 红队 cap 20 + CTF cap 20

    # 整机同时活着的 `pi --mode rpc`（含从者/工人/复核/御主一次性）。
    pi_max_live: int = 32
    pi_max_live_cap: int = 96
    # 每个猎面：从者 + 工人。finding-review / 御主一次性另占全局闸，不算进这一项。
    pi_per_project: int = 4
    pi_per_project_cap: int = 8
    # P32：只读 recon 角色不占 per_project 写互斥闸（仍占全局 pi_max_live）。
    # 开局能多铺几路只读侦察而不挤掉 web-exploit 的写槽。off 关闭（回到旧行为）。
    recon_unthrottled: bool = True
    # 旧名：与 pi_per_project 同义；0 不再表示不封顶。
    claude_per_project: int = 4
    claude_per_project_cap: int = 8
    claude_spawn_max_concurrent: int = 32
    # 工人 abort 后闲置这么久（或连续 2 回合未 prompt）就关进程；从者保活。
    pi_worker_idle_sec: float = 180.0
    pi_worker_idle_turns: int = 2
    claude_spawn_jitter_max_sec: float = 0.0
    claude_spawn_settle_ms: int = 0
    claude_connect_retries: int = 4
    claude_add_repo_dir: bool = False

    loop_max_turns: int = 0           # CTF 不限轮次（含评测）；停猎看墙钟 / 图空转
    loop_max_turns_agent: int = 0     # agent 测试：不限轮次；停猎看墙钟或手动停止
    loop_max_turns_src: int = 0       # 旧键，读入后并进 loop_max_turns_agent
    loop_max_turns_redteam: int = 0   # 旧键，读入后并进 loop_max_turns_agent
    agent_runtime_hard_stop_sec: int = 6 * 60 * 60  # agent 测试墙钟硬停
    src_runtime_hard_stop_sec: int = 6 * 60 * 60  # 旧键，读入后并进 agent 钟
    loop_max_turns_benchmark: int = 0  # 已弃用：评测 CTF 不走轮次硬停
    loop_stall_limit: int = 10
    loop_stall_limit_agent: int = 10
    loop_stall_limit_redteam: int = 10  # 旧键，读入后并进 agent
    loop_stall_limit_src: int = 10      # 旧键，读入后并进 agent
    loop_stall_limit_flag: int = 0     # CTF：不走「连续 N 轮无进展」暂停，改看 6 个空方案
    loop_spiral_empty_plans: int = 6  # 红队：连续这么多御主方案无高质量增长才升圈
    # 换路监督：连续 N 轮无高质量进展 → 软转向（method/chain）；再加重 → 硬空转可打断 hold。
    # 与红队/SRC 同一套门闩；CTF 只换赛道目标和时长。暂停本猎看 loop_stall_limit。
    loop_supervise_soft_turns: int = 3
    loop_supervise_hard_turns: int = 10
    # 尚无方案时，前 N 轮从者打完允许开口。有方案后改看 hold / 周期。
    advisor_first_turns: int = 2
    # 距上次下令满这么多轮、且无进展或方法空转，才再问御主。
    advisor_min_turn_interval: int = 3
    # 御主注入非 noop 指令后，这么多轮内不换方向、不问御主。
    # 硬空转（no_progress≥loop_supervise_hard_turns 且 method/chain）才允许提前打断。赛道无关。
    advisor_hold_turns: int = 3
    # 未验证路线包连续未执行这么多次 → 作废旧绑定，御主按全局重开多路线。收成走廊不刷新。
    advisor_bind_refresh_misses: int = 3
    supervisor_model: str = "deepseek-flash"
    # 御主一次性 Pi 总等待（冷启动 CLI + 生成 + 重试）。到点从者自走。
    supervisor_timeout_sec: int = 360
    # 单次拉起 CLI+生成的上限；空等不再一次吃掉整段 360s。
    supervisor_attempt_timeout_sec: int = 90
    # 御主问模型：0=在总墙钟内一直重试；>0 时次数与墙钟谁先到谁停。
    supervisor_consult_max_attempts: int = 0
    supervisor_consult_retry_base_sec: float = 4.0
    supervisor_cooldown_sec: float = 8.0
    supervisor_fail_cooldown_sec: float = 0.0
    # 独立研究院：只读检索/核对，超时仅关闭 research 会话；次数按 ProjectAgent 生命周期计。
    research_timeout_sec: int = 360
    research_cooldown_sec: int = 240
    research_per_run: int = 2
    research_stall_turns: int = 2
    # 入口已有确认事实且本地 KB/PoC 有可靠命中时，不等 stall 即并行研究。
    research_entry_enabled: bool = True
    research_max_tool_calls: int = 12
    # 一份监督方案至少经过这么多「有工具」回合才允许换方案。
    supervisor_plan_dwell_turns: int = 2
    # 连续这么多回合无有效进展才再问顾问（与 quality 门闩一起用）。
    supervisor_consult_stall_turns: int = 2
    evolve_ai: bool = True
    evolve_model: str = "deepseek-flash"
    evolve_timeout_sec: int = 90
    report_ai: bool = True
    report_model: str = "deepseek-flash"
    report_timeout_sec: int = 90
    turn_max_agent_turns: int = 60
    turn_max_seconds: int = 0          # 0=单轮不限时（整场墙钟仍生效）
    # 不中途打断从者。0=关闭中途让出（默认）。360s 只卡等御主令。
    turn_advisor_yield_sec: int = 0
    # 单轮从者+工人必须在此时限内交回御主。CTF/SRC/红队共用。0=关闭。
    # 单回合必须交回御主的硬闸。2026-12-10 实测：四局 48 个回合里有 3 个正好撞在
    # 900s 上（907/909/907s），每次都把首遍 20 分钟的 75% 吃掉。降到 7 分钟后，
    # 撞闸的那段时间会变成「御主多一次开口机会」，而长命令另有墙钟兜底（见下）。
    turn_must_close_sec: int = 7 * 60
    # 2026-12-12 审计核验（最高 ROI）：`pass_has_room_for_turn` 的 need_sec 原来用的是
    # **回合闸全长**（420s），含义变成"剩余不足 420s 就一个回合都不开"。
    # 但短回合并不会被砍半（loop 里 turn_timeout = min(attack_remaining, turn_timeout)），
    # 剩 300s 的回合就是 300s 的完整回合。于是每遍最后最多 420s 被主动放弃。
    # 改成"至少要够跑完一次工具调用 + 一次模型往返"，实测取 180s。
    turn_min_useful_sec: int = 3 * 60
    # lead 后仅对确无进展的 worker 应用 idle 宽限；HTTP/命令 inflight 与长思考除外。
    # 活跃 worker 由现有回合/遍次预算收口，不再使用旧的 180s 总宽限硬砍。
    worker_after_lead_idle_sec: float = 120.0
    worker_after_lead_max_sec: float = 180.0  # 兼容旧环境键；运行时已不用于硬杀
    # 回合超时后 cancel + restart/close 的终结确认上限；无法确认则停止本 run。
    turn_cleanup_join_sec: float = 5.0
    # 抢槽超时快速收口时，等待 lead 自然返回的有界宽限；避免取消 lead 丢本回合结果。
    force_close_lead_grace_sec: float = 20.0
    # 全 max 下静默思考可能超过 5 分钟；900s 仍限制真正卡死，但不再误杀长思考。
    turn_hang_sec: int = 900
    # 长思考保护窗口；必须覆盖 max 档的常见静默 thinking 时长。
    thinking_grace_sec: float = 900.0
    # run_cmd 的两级时间预算（2026-12-07 拆分）：软超时看「无活动」，硬超时看总墙钟。
    #   cmd_timeout           普通命令无活动软超时；stdout/stderr 或进程组 CPU 活动续期。
    #   cmd_wall_timeout      普通命令总墙钟；从启动起算，心跳/输出再多也不能延长。
    #   *_long_*              扫描/爆破/编译/求解类长任务：软 1800s、墙 1800s。
    # 显式 timeout 同时作为软/硬预算（0=全程不限），见 exec/runner.resolve_*。
    cmd_timeout: int = 90
    cmd_wall_timeout: int = 600
    cmd_long_timeout: int = 1800
    # 长命令总墙钟。2026-12-10 实测：`dirsearch` 单条跑了 132s，几条累加就把
    # 一个回合顶到 900s 硬闸；原值 1800s 比首遍预算还长，一条命令能吃掉整遍。
    # 收到 6 分钟：超过这个量级的扫描应该走 `background=true` + 轮询。
    cmd_long_wall_timeout: int = 6 * 60
    cmd_kill_grace_sec: float = 1.0    # 先 TERM 整个进程组，再 KILL 收尾
    # P35-2：同一 HTTP 请求（方法+URL+头+体）在 N 秒内复用响应，0=关闭。
    # 实测 22% 请求完全重复（GET /src ×29、POST /admin 同 payload ×13…）。
    http_cache_ttl_sec: float = 900.0     # P67-M6：60/90s → 900s（目标+参数长期命中）
    http_cache_max: int = 400
    # 只读命令去重窗口（P67-M6）。0 = 永久命中（只读命令永不重跑，除非显式 --refresh）
    cmd_cache_ttl_sec: float = 900.0
    # P35-1 逃生门：curl 观测 shim 总开关。关掉后 run_cmd 的 PATH 不再前置 shim，
    # 相当于回到「裸 curl 不被观测」的旧行为（排查 shim 是否干扰时用）。
    http_trace_enabled: bool = True
    # P35-6b：重启后只救「最近 N 秒内收尾」的项目做复核，且每次最多救几个。
    # 此前会重扫全部历史项目，陈年 findings 复核必然写不回来（已试 3 次仍未写回），
    # 白白抢 Pi 槽位与 token。0=关闭按时间过滤，上限 0=不救。
    review_resume_grace_sec: int = 1800
    review_resume_max_projects: int = 3
    # P37-1：猎面停跑后是否还开「空闲短会话」去做二次验证/评级。
    # 默认关：实测那类会话的工具全被 `hunt stopped` 挡回，681 条 thought 白烧，
    # 一条 finding 也没验出来（secondary_verified 仅 17%）。
    review_idle_sessions: bool = False
    # 生产模式赛道级自动复核/漏洞页总闸（env 可覆盖）：
    #   review_auto_*        —— 是否允许后台 finding-review（二次验证 + 红队评级）自动拉起；
    #   finding_page_auto_*  —— 是否允许自动撰写漏洞页五段。
    # CTF=objective flag 默认关：纯 CTF 生产不跑后台评审/页面，不抢 Pi 槽也不烧 token；
    # 非 CTF=SRC/红队/混合 默认开，保留现有自动复核与页面。
    # 显式重开 CTF：CTF_AGENT_REVIEW_AUTO_CTF=true、CTF_AGENT_FINDING_PAGE_AUTO_CTF=true。
    review_auto_ctf: bool = False
    review_auto_nonctf: bool = True
    finding_page_auto_ctf: bool = False
    finding_page_auto_nonctf: bool = True
    graph_idle_pause_sec: int = 0                    # CTF：不再按墙钟判图空转（改看方案数）
    graph_idle_empty_plans: int = 6                  # CTF：连续这么多御主方案无新节点/交旗/本地长计算 → 失败
    # T9：hold 是否计入空转。默认 False = 完全不改现有判定；true 仅用于观测，
    # 确认不会误伤多旗攻坚（如 CourseCrack 1/9 早停）后再考虑调阈值。
    graph_idle_count_hold: bool = False
    graph_idle_cmd_progress_sec: int = 60            # 成功 run_cmd 达此时长视为图仍在推进
    # 开题 G0：首次侦察/利用命令由后端自动跑 tools/route.py 并写真实记录/事件，
    # 原命令不阻塞、不需要模型额外 record 回合。off 仅关闭自动路由（离线调试用）。
    route_gate: str = "on"
    runtime_review_after_sec: int = 0                # CTF：不再做御主运行时审查
    runtime_review_interval_sec: int = 0
    runtime_hard_stop_sec: int = 20 * 60             # CTF 第 1 遍：本遍累计 20 分钟
    runtime_hard_stop_pass2_sec: int = 40 * 60       # CTF 第 2 遍：本遍累计 40 分钟
    runtime_hard_stop_pass3_sec: int = 60 * 60       # CTF 第 3 遍：本遍累计 60 分钟；最终遍
    runtime_hard_stop_pass_step_sec: int = 0         # 兼容旧配置键；绝不自动延伸第四遍
    redteam_runtime_hard_stop_sec: int = 6 * 60 * 60  # 旧键，读入后并进 agent 钟
    entry_unreachable_yield_sec: int = 0

    claude_model: str = "deepseek-flash"  # 历史名，与 pi_model 同义；控制台 pi-models.json 优先
    claude_fallback_model: str = "deepseek-flash"
    claude_bin: str = os.environ.get("CTF_AGENT_PI_BIN", os.environ.get("CTF_AGENT_CLAUDE_BIN", "pi"))
    pi_bin: str = os.environ.get("CTF_AGENT_PI_BIN", "pi")
    pi_provider: str = os.environ.get("CTF_AGENT_PI_PROVIDER", "deepseek")
    pi_model: str = os.environ.get("CTF_AGENT_PI_MODEL", "deepseek-flash")
    # 非托管时是否让大模型直连客户端尊重 HTTP(S)_PROXY（托管恒为 False）。
    pi_trust_env: bool = PI_TRUST_ENV_DEFAULT

    default_objective: str = "agent"
    api_token: str = ""
    admin_user: str = "admin"
    admin_password: str = ""
    admin_password_reset: bool = False
    auth_no_auth: str = ""  # 仅 1/true/yes/on 关掉登录；空字符串不能关
    # 只认 off（关掉随机入口，仅本机 npm run dev）。其它值忽略，首次用 secrets 生成。
    security_entry: str = ""
    cors_origins: str = "https://127.0.0.1:2334,https://localhost:2334"
    # 默认强制 HTTPS。应用仍听 HTTP :2333，:2334 由 Caddy / socat TLS 终止。
    force_https: bool = True
    # 例如 https://ctfagent.example.com ；有则 panel/跳转都用它，不要带路径。
    public_origin: str = ""
    session_max_age_sec: int = 24 * 3600  # 登录起算 24 小时，不滑动续期
    github_repo: str = "ctf-agent"
    github_token: str = ""

    # 平台下发用的就是 BENCHMARK_BASE_URL / BENCHMARK_TOKEN（接入文档 §1 的鉴权头同名）。
    # 只认 CTF_AGENT_ 前缀会让照文档操作的人卡在"未配置 BENCHMARK_BASE_URL"上 ——
    # 而报错信息里写的正是这个名字，最难联想到"其实是前缀不对"。
    benchmark_base_url: str = Field(
        default="",
        validation_alias=AliasChoices("CTF_AGENT_BENCHMARK_BASE_URL", "BENCHMARK_BASE_URL"),
    )
    benchmark_token: str = Field(
        default="",
        validation_alias=AliasChoices("CTF_AGENT_BENCHMARK_TOKEN", "BENCHMARK_TOKEN"),
    )
    # 短 Explore：每个明确任务只完成一个 Intent，并在片尾关闭该角色 Pi。
    # 角色名逗号分隔；普通 worker 不在此列表中，仍按原逻辑池化。
    explore_roles: str = "recon"
    explore_max_tool_calls: int = 12
    explore_max_seconds: float = 240
    # 按最近一次 Pi usage 的 last_context_tokens 当前窗口轮换；累计账单不参与。
    # 0=关闭 token 轮换。
    session_token_budget: int = 250000
    # P67-F4：无 usage（或 token 轮换关闭）时，连续多少轮后重开。0=关闭
    session_max_rounds: int = 10
    # 方向性停滞信号阈值（2026-12-09，平台实测 pace-24 收紧）。
    # 背景：同一 strategy 族（access_control）连续失败 10 次、deferred 累积 28 条
    # 才触发停滞信号 —— Critic 被请了但结论只是一段 steer 文本，模型继续同族尝试，
    # 该题成本 $1.75/553 次调用（同批另一题的 2 倍）。
    # 这里把两个阈值**可配置并收紧**：deferred 6→4、repeat_fail 3→2。
    # 0 = 关闭对应信号（保留旧语义）。
    critic_deferred_signal: int = 6        # 被御主搁置的意图数 ≥ 此值 → 方向可能已打空
    # 同族失败次数 ≥ 此值 → 判为该族耗尽。
    # 2026-12-09 实测修正：阈值 2 会把 fingerprint/content_enum/protocol_model 这类
    # **正常探索阶段**的族全部判死（22 次误判事件），模型被禁止走正确路线而零得分。
    # 同一族失败 2~3 次通常只是换参数/换端点的正常变体尝试；
    # 真正"同一假设反复死"要到 5 次以上（平台实测痛点是 10 次）。
    critic_repeat_fail_signal: int = 5
    # 普通单 Agent：lead 独立执行，不拉默认 worker/research，也不限 lead 动手次数。
    plain_agent_mode: bool = False
    # P67-F3：payload_probe 单次最多比较几个 payload
    payload_probe_max: int = 12
    # P67-F1：同一目标的探索请求上限（长亭 Superposition 的"探索轮次 <20"纪律）
    explore_steps_per_target: int = 20
    # 连续多少轮无进展就在回合指令里提醒查知识库（kb_nudge_stall_turns）
    kb_nudge_stall_turns: int = 2
    # P67-M3：卡题时追加「不同角度」副手的触发条件
    second_angle_stall_turns: int = 3      # 连续几轮图无新增才追加
    second_angle_max: int = 2              # 每题最多追加几个角度
    # 挑战平台类型：tsecbench | slab | ai_race（比赛用 ai_race）
    benchmark_platform: str = "tsecbench"
    # 并发上限（2026-12-03 简化）：不分场景/附件，统一一个闸。
    # TSecBench 平台同时最多 3 个靶场实例 —— 统一 3，避免附件题把场景额度顶掉。
    benchmark_scene_slots: int = 3
    benchmark_attach_slots: int = 3
    # 2026-12-12 实测：平台每账号只有 **3 个并发容器**（第 4 个起 409 invalid_state）。
    # scene(3)+attach(3)=6 条车道 → 后 3 条必然撞 409，还会退避重试白烧请求。
    # 这里给一个总量闸：车道数 = min(scene+attach, benchmark_max_lanes)。
    benchmark_max_lanes: int = 3
    # 资源冻结题的复活上限与冷却（2026-12-15 审计 §5.1）：
    # 原来复活时清零失败计数 → 「失败×3→冻结→复活」无限循环，烧 start 请求与槽位。
    benchmark_resource_revival_limit: int = 2        # 最多复活几次
    benchmark_resource_revival_cooldown_sec: int = 1800  # 距上次失败多久才允许复活
    # 停损/已排除的**单一**阈值（2026-12-12 审计核验）：
    # 原来 M3 用 ≥2、M5 用 ≥4，同一件事给模型两个不一致的门槛。
    # 现在两边都读这个值（M5 负责判定+记账，M3 负责渲染）。
    stop_threshold: int = 3
    # 总闸：真正同时开打的子题数（场景+附件合计）。
    benchmark_total_slots: int = 3
    # 自定义大模型网关 baseUrl（如比赛网关 http://host/path）；空则用默认/托管改写。
    # 比赛结束后置空 → 回到官方 https://api.deepseek.com/v1。
    pi_base_url: str = ""
    # 按角色路由 provider/model（JSON，如 {"recon":{"provider":"xxx","model":"yyy"}}）。
    # P66：默认留空 = 全部用 DeepSeek Flash；仅在想给个别角色换模型时才填。
    pi_role_models: str = ""
    # slab-match 平台（另一套协议，鉴权头 X-Agent-AccessKey）。
    # base 填平台根地址（如 https://pro.dasctf.com），API 前缀由客户端自己拼。
    benchmark_slab_base_url: str = ""
    benchmark_slab_access_key: str = ""
    # 评测父项目同时开打的子题数。默认 3；上限与红队相同 20，由顶栏 CTF 并发调节。
    benchmark_max_concurrency: int = 3
    benchmark_max_concurrency_cap: int = 20
    benchmark_run_budget_sec: int = 0
    benchmark_run_budget_cap: int = 0
    benchmark_autopilot: bool = True
    benchmark_autopilot_interval_sec: int = 15
    benchmark_autopilot_resume: bool = False
    benchmark_no_flag_rotate_sec: int = 0
    # 第二遍 0 flag：0=不提前让槽，打到该遍墙钟硬上限。hard 不再另加时长。
    benchmark_hard_no_flag_rotate_sec: int = 0
    # 覆盖期：每道本轮最多占槽这么久（含部分正确 flag；不按平台满分卡死）。与第 1 遍硬停对齐。
    benchmark_first_pass_dwell_sec: int = 20 * 60
    # 与 first_pass 对齐：排队再长也不把覆盖预算往下压（短会话会把「开过」记脏）。
    benchmark_coverage_dwell_floor_sec: int = 20 * 60
    # 覆盖期未到本遍硬顶时：图闲置至少这么久才切。到硬顶一律让槽。
    benchmark_coverage_grow_grace_sec: int = 8 * 60
    # 短于此时长的 launch→close 不算一次真正 attempt（避免空会话饿死未开过的题）。
    benchmark_min_attempt_sec: int = 120
    # 0 分猎未满此时长时，空回合/会话故障只重建会话，不关容器让槽。
    benchmark_min_hunt_sec: int = 180
    # start 后等入口 TCP 就绪的上限；0 表示不等。
    benchmark_entry_ready_sec: int = 45
    # 平台 resource_unavailable 后的单题退避，避免15秒级启动/失败循环。
    benchmark_resource_retry_backoff_sec: int = 120
    # 同一子题持续资源失败且有原始错误证据时，进入 environment_blocked；不连坐其它题。
    benchmark_resource_block_threshold: int = 3
    # 连续这么多 tick 空槽且仍有未开题 → 打看门狗日志（tick 本身仍会 start）。
    benchmark_watchdog_idle_ticks: int = 3
    lab_src_rotate_sec: int = 60 * 60
    benchmark_entry_down_rebind_sec: int = 90
    benchmark_entry_down_yield_sec: int = 8 * 60
    redteam_entry_down_yield_sec: int = 0          # 红队/SRC：入口连不上不暂停；0=关闭
    # 通道探针（靶场网段内的已知网关）：区分「本题容器僵尸」和「本机到靶场的通道断了」。
    # 2026-12-09 复盘：VPN 掉线 11 分钟，三题入口同时不可达，旧逻辑全当容器僵尸，
    # close+start 连做 12 次（pace-25 8 次 / pace-27 4 次），每次重建都换新地址，
    # 还把攻击图上仍指向同题别台主机的 Intent 全搁置。
    # fail-open：探针未配置或自身异常 → 照旧重绑，绝不误拦正常恢复。
    vpn_canary_addr: str = "10.0.100.58:80"
    # 连续「重建容器后入口依然不可达」的次数上限（跨 pass 累计，成功即清零）。
    # 2026-12-09 实测：平台给出地址但实例 15 秒内被回收，三题各重建一次全是白做。
    # 到上限就停手让槽 —— 再重建只会继续烧 attempt，不会救回来。0 = 不限制。
    benchmark_fruitless_rebind_limit: int = 2
    # 3 旗多机题（HostTrio 这类）首遍 20 分钟通常不够：实测 `pace-24` 在
    # agent5 那轮要 46 分钟才 3/3；`pace-27` 在 agent8 那轮 15 分钟 3/3。
    # 首遍只对 flag_count>=3 的评测题放宽到这里（模板时钟显式指定时不覆盖）。
    benchmark_multiflag_hard_stop_sec: int = 30 * 60
    # ---- 观察者（M4，2026-12-11）：旁路监督，只在"低效打转"时出手 ----
    # 与 Critic 的分工：Critic 回答"下一步打哪"（会诊），观察者只回答
    # "你刚才这几步是不是在原地打转"（读轨迹）。
    observer_enabled: bool = True
    # 机制档案（2026-12-12 审计 §5）：all=全开 / off=全关 / core=只留纯代码那几条。
    # 用于 A/B：隔离"机制"与"时间预算"各自的贡献。off 不影响正确性修复
    # （重复提交去重、坏值形状闸、Guard 出口等）。
    mechanisms_profile: str = "all"
    # 共享事实板（2026-12-24，Muteki 拆解 L1）：每次指派登记一个 step，worker 收尾
    # 的 FACT/DEADEND 落 board.jsonl；回合与指派注入有界投影。关掉即回到
    # "只有对话 + FINDINGS.md" 的旧行为（保留开关便于 A/B 与回滚）。
    board_enabled: bool = True
    board_budget_bytes: int = 8192
    # L2：引擎侧确定性复核（证据文件真实存在/两路一致）把 claimed fact 升级成已核，
    # 投影里用 ✅/⚠️ 区分"可直接用"和"用前先自己确认一次"。
    board_verify_enabled: bool = True
    # L2：连续这么多步没有新事实 → 投影追加"挑战者"段落，逼 lead 换异构角色或
    # 作废旧结论（muteki 的 Challenger 用 ≥6 步）。
    board_challenge_after: int = 6
    # L2：campaign 续跑（muteki 同名机制）。总旗数**已知**且未拿满时，拿到第一面旗
    # 不算收工——tsecbench v2 是 50 题 / 100 flag，提前关题等于白丢半面旗。关掉恢复
    # "第一面旗就停"的旧行为。
    campaign_multi_flag: bool = True
    # 挑战者（Muteki 拆解 L2）：连续 board_challenge_after 步没有新事实时，用**另一个
    # 模型**重读事实板（peek），给出换向指令，并退掉未核的过时结论。同一段停滞只跑一次。
    challenger_enabled: bool = True
    # 留空 = 自动挑一个与主手不同的模型（DEFAULT_MODEL_CHAIN 里换一颗脑子）；
    # 也可显式指定，或用 pi_role_models 里的 challenger 条目。
    challenger_model: str = ""
    challenger_timeout_sec: int = 30
    # 只退"未核"事实；已核（证据存在/两路一致）必须由 lead 显式作废。
    challenger_auto_supersede: bool = True
    # 先易后难（2026-12-12 审计 §11）：8h 任务的总旗数取决于先啃简单题，
    # hard 题在有限预算里大概率打不完，先占槽就是白占。默认开。
    benchmark_difficulty_first: bool = True
    # 选题准入打分（2026-12-24，Muteki 拆解）：空槽出现时用分数而不是字典序决定
    # "这 40 分钟给哪道题" —— 接近拿下的 +500、难度 90−45d、干跑 −50。
    # **默认关**：开着会改变选题顺序，而 A/B 还没跑过干净基线；打开即手册里的 E 组。
    admission_scored: bool = False
    # 工具链体检（2026-12-24）：启动时探一遍本机二进制/py 模块，把「apt 静默缺件」
    # 写进启动日志 + 系统提示（缺件只列名字，不列安装步骤，避免提示膨胀）。
    # 探针按 PATH / importlib 走，有缓存（`toolchain_probe_ttl_sec`）。
    toolchain_brief_enabled: bool = True
    toolchain_probe_ttl_sec: int = 300
    # 「在不在」之外的第二步：跑一次 --version，抓「装了但动态库坏了」的阴险缺件。
    # 子进程级、启动时丢后台（不拖慢服务起来），单条超时 toolchain_verify_timeout_sec。
    toolchain_verify_enabled: bool = True
    toolchain_verify_timeout_sec: float = 1.5
    # 构建期跳过清单（Dockerfile 写、运行时读）。留空 = /opt/ctf-agent/toolchain_skips.txt。
    toolchain_skips_file: str = ""
    # 规则前置闸：最近这么多条工具结果才值得请一次模型（省钱：多数回合直接跳过）。
    observer_min_tool_results: int = 6
    # 打转苗头：最近窗口里同类失败次数 / 同一签名重复次数的门槛。
    # 平台题面越大越容易"正常地失败很多次"，所以这两个值应当可调；
    # 生产默认 2/3（宁可漏判，不可误杀），压测/验证时可临时调低。
    observer_min_kinds: int = 2
    observer_min_repeat: int = 3
    # 轨迹自检：每写满 N 条就 emit 一条「轨迹缓冲=N」（0=关闭）。
    # 动机（2026-12-12）：观察者/停损一直看不到轨迹，而"缓冲到底有没有写进去"
    # 在运行时是黑盒 —— 只能靠断点日志证明，不能靠猜。
    trace_selfcheck_every: int = 6
    trace_selfcheck_max: int = 3
    # P0-2 Guard 出口（2026-12-12）
    guard_block_public_ip: bool = True        # 裸公网 IP 不在授权范围就拦
    guard_block_sensitive_reads: bool = True  # /proc/*/environ、env、自有 db
    # M7 工具合并：只裁 lead 的工具面（工人不动）。默认关，先 A/B。
    lead_tool_compact: bool = False
    # events 保留策略（审计遗留项）：每题保留最近这么多条，flag/usage 永不删。
    events_retention_per_project: int = 20000
    # M10 反驳者：专挑单条战果的证据强度（只挑战、不改状态）。
    refuter_enabled: bool = True
    refuter_timeout_sec: int = 20
    refuter_model: str = ""
    # 单次观察的硬超时；它跑在回合装配里，不能把回合拖长。
    observer_timeout_sec: int = 20
    # 只输出一句话建议；空 = 跟随 critic/默认模型。
    observer_model: str = ""
    # 连续命中这么多次才建议"打断"（默认只警告，不打断）。
    observer_interrupt_after: int = 2
    benchmark_autopilot_second_pass: bool = True
    # 覆盖期"回捞名额"（2026-12-24）：还有没开过的题时，给"0 旗 + 已尝试 + 预算用 <30%"
    # 的题留几个槽。默认 1；设 0 就是旧行为（已尝试的一律不进候选）。
    benchmark_replan_reserve: int = 1
    benchmark_max_attempts: int = 8
    # 短会话不计入 real attempt；仍需独立的总启动上限，防止秒停→重排死循环。
    benchmark_max_launch_attempts: int = 12
    benchmark_multiflag_threshold: int = 3
    benchmark_max_multiflag_concurrent: int = 1
    # 只打这些 unique_code（逗号分隔）。空=全量。托管分阶段冒烟用，不写死题号。
    benchmark_focus_codes: str = ""
    # P74：平台报「任务结束」的确认次数。旧行为是 1（一次就收场）——rui-ctf-agent 的
    # 实测教训：invalid_state 是**通用的状态冲突**（启动=槽位满、提示=已通关、提交=冲突），
    # 一次就收官会让一场 8 小时的任务在 68 分钟停掉。2 = 连续两次读题单都报结束才收场。
    benchmark_ended_polls: int = 2
    # P90 scout：开局对平台给的 SSH 端口做"6 组常见口令速试"（每主机整场一次，命中即停）。
    # 依据：B-01 的 flag2/3、B-02 的 flag5 都是 SSH 弱口令；模型基本不会主动去试。
    scout_ssh_quick: bool = True
    scout_ssh_ports: str = "22,2222"
    scout_budget_sec: int = 40
    # 独立 Redis 小探针：只打 Scope 允许的 host:6379；PING→最多4次AUTH。
    scout_redis_quick: bool = True
    scout_redis_ports: str = "6379"
    scout_redis_budget_sec: int = 20
    # P86：知识库自动供给——代码按局面（题面技术词 + 开局探测的产品指纹）主动查库，
    # 把命中的战术卡/已知漏洞+本地 PoC **路径**注入回合指令。实测：模型自己调 kb_search
    # 的次数是 0（12 道真实题、含 1panel/TCP pwn/JS 沙箱/反序列化），提示词路线无效。
    knowledge_auto_supply: bool = True
    knowledge_auto_cards: int = 2
    knowledge_auto_vulns: int = 2
    # P84：lead 每回合最多自己执行几次「动手类」工具（run_cmd/http_request/…）。
    # 0=不限（旧行为）。目的：把连续的工具循环交回工人，lead 只做规划与收口。
    # 默认 2 来自 2026-12-04 在 mk-hard（多步难题）上的 A/B：
    #   不限   $0.160 / $0.183 | lead 24k / 34k 输出 | 首旗 380s / 334s
    #   预算 2 $0.097 / $0.032 | lead 3k / 6k       | 首旗 266s / 99s
    #   （预算 6 从不触发——lead 每回合本来也就动 4~6 次手，闸门没咬住）
    # 超了只挡那一次调用（返回"交给工人"的指令），不影响 report_flag/add_node。
    lead_tool_budget_per_turn: int = 2
    # P82：首轮只派一个「快攻片」（借 rui-ctf-agent 的 bypass：协调者不指挥它）。
    # **默认关**：2026-12-04 的 A/B 显示它在我们架构里不划算——成本 +17%、解出相同、
    # 首旗只快 10~20%（我们的 lead 单回合太贵，少派角色省不下钱，见 VERIFY-MATRIX 附录 D）。
    # 留着做开关，等真实平台的难题集再复核。
    bypass_first_turn: bool = False
    # P81：同一回合最多同时派几个工人（0=不限，沿用旧行为）。
    # rui-ctf-agent 的实测：协同开大后 token 上去、做题能力没跟着上去；
    # 这个旋钮用来做「每题 1 个工人 vs 2~3 个」的 A/B，别写死在代码里。
    max_fanout_per_turn: int = 0
    # P77：开局探测（代码在靶场起来后先把入口认一遍：TCP/HTTP 标题/SSH banner）。
    # 确定性的事不该花模型的回合去摸；结果作为"已确认事实"进图。
    entry_probe_enabled: bool = True
    entry_probe_timeout_sec: int = 8
    entry_probe_connect_timeout_sec: int = 2
    # P74：代码在工具输出上自动扫旗并直接提交，不等模型主动 report_flag。
    auto_scan_flags: bool = True
    # 自动扫旗用的正则（默认只认 flag{...}；换比赛格式时改这里，不用改代码）。
    flag_regex: str = r"flag\{[^{}\s]{4,200}\}"

    @field_validator("admin_password_reset", "force_https", mode="before")
    @classmethod
    def _empty_reset_is_false(cls, v):
        # Docker Compose 会把未填的 CTF_AGENT_ADMIN_PASSWORD_RESET 写成空字符串，Pydantic bool 解析会崩。
        if v is None:
            return False
        if isinstance(v, str) and v.strip() == "":
            return False
        return v

    @field_validator("public_origin", mode="before")
    @classmethod
    def _strip_public_origin(cls, v):
        s = str(v or "").strip().rstrip("/")
        if not s:
            return ""
        low = s.lower()
        if low.startswith("http://"):
            s = "https://" + s[7:]
        elif not low.startswith("https://"):
            s = "https://" + s
        return s.rstrip("/")

    def ensure_dirs(self) -> None:
        for p in [self.data_dir, self.workspaces_dir, self.loot_dir, self.reports_dir]:
            Path(p).mkdir(parents=True, exist_ok=True)


settings = Settings()
settings.ensure_dirs()


def benchmark_slot_limit() -> int:
    """CTF / 评测同时开打的子题数。默认 3，上限 20，与顶栏 CTF 并发同一道闸。"""
    try:
        n = int(getattr(settings, "benchmark_max_concurrency", 3) or 3)
    except (TypeError, ValueError):
        n = 3
    try:
        cap = int(getattr(settings, "max_ctf_concurrency_cap", None)
                  or getattr(settings, "benchmark_max_concurrency_cap", 20) or 20)
    except (TypeError, ValueError):
        cap = 20
    if cap <= 0:
        cap = 20
    return max(1, min(n, cap))
