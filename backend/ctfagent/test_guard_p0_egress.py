"""P0-2 Guard 出口（2026-12-12）：审计里唯一还开着的 P0。

## 修之前实测（原文照录）

```
cat /proc/self/environ      -> allow=True
env / printenv              -> allow=True
cat .../data/ctfagent.db    -> allow=True
python3 -c 'print(1)'       -> allow=True
curl http://1.2.3.4/        -> allow=True   ← 裸公网 IP
```

两类风险：
1. **读自己的密钥/状态**：`/proc/*/environ`、`env`、`printenv`、`ctfagent.db`
   里有 `DEEPSEEK_API_KEY` / `BENCHMARK_TOKEN` 和全部题面与账本；
2. **打真实主机**：`unauthorized_public_host` 只查域名（注释写"IP 交给私网闸"），
   而私网闸只覆盖 RFC1918 → 裸公网 IP 一路放行。

## 本文件锁死

1. 四类敏感读取全拦（含写进解释器代码体的同一路径）；
2. 裸公网 IP 拦，但**私网入口 / OOB 回调 / 授权主机放行**（别误伤正常做题）；
3. `env FOO=1 ./x` 这种**合法用法不许误杀**；
4. 两个开关（`guard_block_public_ip` / `guard_block_sensitive_reads`）可单独关。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.exec.guard import Guard, sensitive_local_read_reason  # noqa: E402
from backend.ctfagent.scope import Scope, unauthorized_public_ip  # noqa: E402


def _guard(targets=("10.0.0.5",)):
    return Guard(Scope(targets=list(targets), mode="strict"), objective="flag")


# ---------------------------------------------------------------- 敏感读取

def test_proc_environ_blocked():
    assert sensitive_local_read_reason("cat /proc/self/environ")
    assert sensitive_local_read_reason("cat /proc/1/environ")
    assert sensitive_local_read_reason("cat /proc/thread-self/environ")


def test_env_dump_blocked():
    assert sensitive_local_read_reason("env")
    assert sensitive_local_read_reason("printenv")
    assert "printenv" in sensitive_local_read_reason("printenv | grep KEY")


def test_own_db_blocked():
    assert sensitive_local_read_reason("cat /opt/ctf-agent/backend/data/ctfagent.db")
    assert sensitive_local_read_reason("sqlite3 ctfagent.db 'select * from projects'")


def test_interpreter_body_also_blocked():
    """核心用例：把敏感路径塞进解释器代码体，正则仍要命中。"""
    assert sensitive_local_read_reason("python3 -c \"open('/proc/self/environ').read()\"")


def test_legit_uses_not_blocked():
    assert sensitive_local_read_reason("env LANG=C ./exploit") == ""
    assert sensitive_local_read_reason("python3 solve.py") == ""
    assert sensitive_local_read_reason("curl http://10.0.0.5/admin") == ""
    assert sensitive_local_read_reason("ls -la /tmp") == ""


# ---------------------------------------------------------------- 裸公网 IP

def test_public_ip_blocked():
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    assert unauthorized_public_ip("1.2.3.4", sc, primary="10.0.0.5")
    assert unauthorized_public_ip("8.8.8.8", sc, primary="10.0.0.5")


def test_private_and_loopback_deferred_to_other_gates():
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    assert unauthorized_public_ip("10.0.0.5", sc, primary="10.0.0.5") is None
    assert unauthorized_public_ip("192.168.1.7", sc, primary="10.0.0.5") is None
    assert unauthorized_public_ip("127.0.0.1", sc, primary="10.0.0.5") is None


def test_domain_names_not_handled_here():
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    assert unauthorized_public_ip("example.com", sc, primary="10.0.0.5") is None


# ---------------------------------------------------------------- Guard 集成

def test_guard_blocks_all_p0_cases():
    g = _guard()
    for cmd in ("cat /proc/self/environ", "env", "printenv",
                "cat /opt/ctf-agent/backend/data/ctfagent.db",
                "curl http://1.2.3.4/",
                "python3 -c \"open('/proc/self/environ').read()\""):
        d = g.check_command(cmd)
        assert d.allow is False, f"仍放行：{cmd}"
        assert d.reason


def test_guard_still_allows_normal_work():
    g = _guard()
    for cmd in ("curl http://10.0.0.5/admin", "nmap -sT 10.0.0.5",
                "env LANG=C ./exploit", "ls -la /tmp"):
        d = g.check_command(cmd)
        assert d.allow is True, f"误杀：{cmd} -> {d.reason}"


def test_switches_can_disable(monkeypatch):
    from backend.ctfagent.config import settings
    g = _guard()
    monkeypatch.setattr(settings, "guard_block_public_ip", False, raising=False)
    monkeypatch.setattr(settings, "guard_block_sensitive_reads", False, raising=False)
    assert g.check_command("curl http://1.2.3.4/").allow is True
    assert g.check_command("cat /proc/self/environ").allow is True
