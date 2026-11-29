"""2026-11-10 第九轮：把实盘踩到的经验沉淀成工具 + 纪律。

本轮的每一条都对应一次真实卡点（不是推测）：

## 1. JNDI/LDAP（`tools/webprobe/jndi_ref.py`）
某题服务端让你填 `ldap://` 地址并会去连。四个坑逐个踩过：
  · `ldap://` 被 WAF scheme 黑名单拒 → 只能 `ldaps://`，**必须提供 TLS**；
    纯 LDAP 会在 ClientHello 阶段被 reset，报 `SocketException: Connection reset`，
    极易误判成「跨网段不通」。
  · RefAddr 直接写成 `forceString="…"` 会被 `com.sun.jndi.ldap.Obj` 整个忽略
    → 必须编码进 `javaReferenceAddress`（`#pos#type#content`）。
  · Tomcat `BeanFactory` 第一行是 `if (obj instanceof ResourceRef)`，
    而 LDAP 普通属性只能解出 `javax.naming.Reference` → 必须走 `javaSerializedData`
    投递序列化的 `ResourceRef`。判据很清晰：故意写错工厂类名会返回完整 Reference，
    写对却返回 null（工厂被调用但类型不匹配）。
  · EL 在**静态类型**上找方法：`forName(...)` 返回 `Class`，所以
    `.getRuntime()` 报 `MethodNotFoundException: class java.lang.Class.getRuntime()`，
    要改成 `.getMethod('getRuntime').invoke(null)`。

## 2. SSRF 绕过
  · 私网拦截 → IPv6 映射 `[::ffff:10.0.0.5]`；
  · 域名白名单 → `http://allow-host@内网IP:port/`（userinfo 混淆）。

## 3. FreeMarker 误判（整题卡死的直接原因）
我把 `?upper_case` 这类带问号语法一直没试，只测了 `.method()` / `.length`
（在 FreeMarker 里本就不合法），于是把引擎判成「自制受限求值器」，
方向彻底跑偏。正确做法是先指纹引擎。

## 4. flag 在哪（流程纪律）
  · `grep -rI` 的 `-I` 会静默跳过二进制文件 → 差点得出「文件系统没有」的错误结论；
  · 某题 flag 只在 uvicorn 进程的匿名内存段里，文件/环境变量/SQLite 全干净。

## 5. 端口表（一次真实的走错方向）
扫内网时端口列表写了 7001 却没写 7000，而目标就在 7000。代价是整题时间。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
JNDI = REPO / "tools" / "webprobe" / "jndi_ref.py"
FLAGMEM = REPO / "tools" / "flagmem.py"
NETRECON = REPO / "tools" / "netrecon.py"

sys.path.insert(0, str(REPO / "tools" / "webprobe"))
sys.path.insert(0, str(REPO / "tools"))


def _run(script: Path, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(script), *args],
                          capture_output=True, text=True, timeout=timeout)


class TestJndiRefSelftest:
    def test_selftest_passes(self):
        r = _run(JNDI, "--selftest", timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "全部通过" in r.stdout


class TestResourceRefPayload:
    """序列化 ResourceRef 是 BeanFactory 唯一认的形态。"""

    def _mod(self):
        import jndi_ref
        return jndi_ref

    def test_build_and_substitute(self):
        j = self._mod()
        blob = j.build_resource_ref("1+1")
        assert blob[:4] == b"\xac\xed\x00\x05"      # java 序列化魔数
        assert b"BeanFactory" in blob
        assert b"x=eval" in blob
        assert b"1+1" in blob
        # 占位符必须被替换掉
        assert j._PLACEHOLDER not in blob

    def test_length_prefix_updated(self):
        """替换 EL 时必须改写前面的 2 字节长度，否则反序列化会错位。"""
        j = self._mod()
        short = j.build_resource_ref("a" * 5)
        long = j.build_resource_ref("b" * 500)
        assert len(long) - len(short) == 495

    def test_oversized_el_rejected(self):
        j = self._mod()
        try:
            j.build_resource_ref("x" * 70000)
        except ValueError:
            return
        raise AssertionError("超长 EL 应该抛 ValueError")


class TestReferenceEncoding:
    """RefAddr 必须走 javaReferenceAddress；自定义属性名会被忽略。"""

    def _mod(self):
        import jndi_ref
        return jndi_ref

    def test_attrs_use_java_reference_address(self):
        j = self._mod()
        attrs = j.attrs_plain_reference("EL", prop="x")
        names = [n for n, _ in attrs]
        assert "javaReferenceAddress" in names
        # 这几个是「写了也没用」的错误形态，不能出现
        assert "forceString" not in names
        assert "x" not in names

    def test_refaddr_format(self):
        j = self._mod()
        attrs = dict(j.attrs_plain_reference("CMD", prop="q"))
        vals = attrs["javaReferenceAddress"]
        assert vals == ["#0#forceString#q=eval", "#1#q#CMD"]

    def test_serialized_mode_uses_javaserdata(self):
        j = self._mod()
        attrs = dict(j.attrs_serialized("id"))
        assert "javaSerializedData" in attrs
        assert isinstance(attrs["javaSerializedData"][0], bytes)

    def test_ber_shapes(self):
        j = self._mod()
        assert j.bind_resp(7)[0] == 0x30 and 0x61 in j.bind_resp(7)
        assert 0x65 in j.search_done(8)
        e = j.search_entry(9, "cn=x", j.attrs_plain_reference("v"))
        assert e[0] == 0x30 and 0x64 in e

    def test_parse_search_request(self):
        j = self._mod()
        req = j.tlv(0x30, j.tlv(0x02, b"\x02") + j.tlv(0x63, j.tlv(0x04, b"cn=abc")))
        mid, op, dn = j.parse_msg(req)
        assert (mid, op, dn) == (2, 0x63, "cn=abc")


class TestFlagmem:
    def test_selftest_passes(self):
        r = _run(FLAGMEM, "--selftest", timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "全部通过" in r.stdout

    def test_pattern_matches_flag_forms(self):
        import re
        import flagmem
        rx = re.compile(flagmem.DEFAULT_PATTERN)
        assert rx.search("FLAG=flag{8dec16fc-3c40-4392}")
        assert rx.search("CTF{abc_123}")
        assert not rx.search("{plain braces}")

    def test_scan_finds_own_marker(self):
        import os
        import flagmem
        marker = "flag{SELF_" + "z" * 10 + "}"
        hold = marker
        res = flagmem.scan([os.getpid()], max_seg=512 * 1024 * 1024)
        flat = [h for v in res.values() for h in v]
        assert any("SELF_" in x for x in flat), flat[:5]
        del hold

    def test_bad_pid_returns_empty(self):
        import flagmem
        assert flagmem.scan([999999], max_seg=1024) == {}


class TestNetrecon:
    def test_selftest_passes(self):
        r = _run(NETRECON, "--selftest", timeout=180)
        assert r.returncode == 0, r.stdout + r.stderr
        assert "全部通过" in r.stdout

    def test_default_ports_include_the_one_we_missed(self):
        import netrecon
        # 7000 曾经漏掉，导致整题走错方向；这里锁死它和一批同类端口
        for p in (7000, 7001, 8082, 8888, 9200, 2375, 6443, 10250, 15672, 27017):
            assert p in netrecon.DEFAULT_PORTS, f"默认端口表缺 {p}"

    def test_parse_ports(self):
        import netrecon
        assert netrecon.parse_ports("default") == list(netrecon.DEFAULT_PORTS)
        assert netrecon.parse_ports("80,7000") == [80, 7000]
        assert netrecon.parse_ports("7000-7002") == [7000, 7001, 7002]

    def test_filtered_is_not_closed(self):
        """超时（filtered）不能被当成「端口不存在」。"""
        import netrecon
        _, _, st = netrecon.probe("127.0.0.1", 1, timeout=0.4)
        assert st in ("closed", "filtered")
        # 明确 refuse 才是 closed
        assert netrecon.probe("127.0.0.1", 1, timeout=0.4)[2] != "open"


class TestCapabilityRoutes:
    def test_new_tools_registered(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.capability_index import capability_index
        idx = capability_index()
        for t in ("tools/webprobe/jndi_ref.py", "tools/flagmem.py",
                  "tools/netrecon.py"):
            assert t in idx, f"能力索引缺 {t}"

    def test_workers_see_new_capabilities(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.prompts import build_subagents
        j = "\n".join((c.get("prompt") or "") for c in build_subagents("flag").values())
        for t in ("jndi_ref.py", "flagmem.py", "netrecon.py"):
            assert t in j, f"工人提示词看不到 {t}"

    def test_routes_are_shape_based_not_title_based(self):
        """路由必须按「看到的形状」描述，不能出现题号/题名。"""
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.capability_index import ROUTES
        banned = ("bctf", "ATLAS", "SENTINEL", "HELM", "FlowLab", "墨记", "NEXUS")
        for shape, _tool, _cmd, _why in ROUTES:
            low = shape.lower()
            for b in banned:
                assert b.lower() not in low, f"路由形状里出现题名 {b}: {shape[:60]}"


class TestPromptDisciplines:
    """本轮加的每条纪律都要真的进了模板。"""

    def _tpl(self):
        sys.path.insert(0, str(REPO / "backend"))
        from ctfagent.agents.prompts import SYSTEM_PROMPT_CTF_TMPL
        return SYSTEM_PROMPT_CTF_TMPL

    def test_waf_parsing_layer_discipline(self):
        t = self._do = self._tpl()
        assert "fail-open" in t
        assert "解码几次" in t or "%2541" in t

    def test_ssrf_bypass_discipline(self):
        t = self._tpl()
        assert "::ffff" in t
        assert "userinfo" in t

    def test_ssti_engine_fingerprint_discipline(self):
        t = self._tpl()
        assert "FreeMarker" in t
        assert "?upper_case" in t

    def test_flag_location_discipline(self):
        t = self._tpl()
        assert "/proc/<pid>/mem" in t
        assert "-I" in t          # 提醒 -I 会跳过二进制

    def test_port_table_discipline(self):
        t = self._tpl()
        assert "7000" in t
        assert "filtered" in t
