"""响应块表（2026-12-24）：一次调用里 N 个 HTTP 响应，不能让它们塌成一行状态行。

## 素材（T-Vuls 2026-12-08，会话 6051233，13:59:20）

worker 跑的是这条（原文）:

    for p in '/' '/healthz' '/api' … '/diag'; do echo "== path=$p"; \
      curl -s -i --max-time 6 -G --data-urlencode "path=$p" http://10.0.181.145:8080/api/diag | sed -n '1,12p'; done

200 行 / 7783 字节 / 20 个响应。摘要把它压成「关键行（http-2xx×20）」+ 一行 `HTTP/1.1 200 OK`
（`_dedupe` 把 20 条同文状态行合成一条），**标签和 body 全丢** —— 模型看不出哪个 path 回了什么，
转去回读 raw、再重跑命令。这一条命令的两侧，就是这一轮最贵的一次回读税。

## 本文件锁死

1. 多响应输出必须有块表，且**同形块合并、异形块带标签摊开**；
2. 标签取自循环里 `echo "== path=…"` 那一行，不能把上一块的 body 误当标签；
3. 单响应 / 非 HTTP 输出不加噪声。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))

from outsum import render_blocks, response_blocks, summarize  # noqa: E402

PATHS = ["/", "/healthz", "/api", "/api/", "/index", "/admin", "/login", "/flag",
         "/static/", "/status", "/info", "/debug", "/render", "/template", "/ssti",
         "/echo", "/hello", "/name", "/greet", "/diag"]


def _loop_output() -> str:
    """按 004 那条命令的形状造输出：20 个 path，只有 /flag 异形。"""
    lines: list[str] = []
    for p in PATHS:
        length = 78 if p == "/flag" else 237
        lines += [
            f"== path={p}",
            "HTTP/1.1 200 OK",
            "Server: gunicorn",
            "Date: Tue, 08 Dec 2026 13:59:19 GMT",
            "Connection: close",
            "Content-Type: application/json",
            f"Content-Length: {length}",
            "",
            '{"flag":"flag{REDACTED}","label":"intranet-flag"}' if p == "/flag"
            else '{"body":"<!doctype html>\\n<html lang=en>\\n<title>404 Not Found</title>","status":404}',
            "",
        ]
    return "\n".join(lines)


# ---------------------------------------------------------------- 1) 解析

def test_blocks_and_labels():
    blocks = response_blocks(_loop_output())
    assert len(blocks) == 20
    assert blocks[0]["label"] == "== path=/"
    assert blocks[7]["label"] == "== path=/flag"          # 第 8 个就是 /flag
    assert blocks[7]["status"] == "200" and blocks[7]["length"] == "78"
    assert "flag{" in blocks[7]["body_head"]


def test_body_is_not_confused_with_the_next_label():
    """同形响应的签名必须一致 —— 否则「20 个 404 + 1 个异形」合并不了。"""
    blocks = response_blocks(_loop_output())
    assert blocks[0]["sig"] == blocks[1]["sig"]
    assert blocks[0]["sig"] != blocks[7]["sig"]


def test_single_response_is_not_a_block_table():
    one = "HTTP/1.1 200 OK\nServer: gunicorn\nContent-Length: 16\n\n{\"status\":\"ok\"}\n"
    assert response_blocks(one) and render_blocks(response_blocks(one))
    view, meta = summarize(one, "", force=True)
    assert "响应块表" not in view and "blocks" not in meta


# ---------------------------------------------------------------- 2) 摘要视图

def test_summary_carries_the_block_table_with_labels():
    view, meta = summarize(_loop_output(), "", command="for p in ...; do curl -si; done", force=True)
    assert meta.get("blocks") == 20
    assert "响应块表" in view
    assert "== path=/flag" in view                       # 异形块带标签
    assert "flag{REDACTED}" in view                      # 异形体首行
    assert "个同形" in view                              # 19 个 404 合并成一行


def test_block_table_shrinks_the_view_a_lot():
    raw = _loop_output()
    view, _ = summarize(raw, "", force=True)
    assert len(view) < len(raw) * 0.6, f"{len(view)}/{len(raw)}"


def test_non_http_output_is_untouched_by_the_new_section():
    nmap = "\n".join([f"{p}/tcp closed http" for p in range(20, 80)] + ["80/tcp open http"])
    view, meta = summarize(nmap, "", force=True)
    assert "响应块表" not in view and "blocks" not in meta
    assert "80/tcp open" in view
