"""技术栈抽取增强：让 svc 节点带上 apache/php/tomcat（2026-12-11）。

## 为什么

`classify_http_surface` 抽的是**能力面**（graphql/jwt/json_api/html_sink…），
不抽技术栈。于是 `svc:` 节点长期只有 `http / host: / port: / auto` 这些标签：

```
pace-19（p94run，44 个节点）非 host/port 标签：
  http 23, auto 22, path 20, clue-only 9, internal 9, rce 3,
  cve-2021-41773 2, path-traversal 2, flag 2, getflag 2, apache 1
```

**只有 1 个 `apache`** —— 依赖技术栈指纹的机制全部饿死：
M9 同族派卡（要 ≥2 token）、跨题经验复用、按栈选路线。

## 本文件锁死

1. `Server` / `X-Powered-By` / `X-Generator` / `Set-Cookie` 名 / 正文特征 / URL 后缀
   六条来源都要能抽；
2. **fail-safe**：抽不到就返回空数组（403 空响应、纯 JSON API 很常见），
   绝不猜一个错的技术栈去误导派卡；
3. 有上限（8 个），别把节点标签打爆；
4. **不并进 `ctx.entry_surface`**：那个字段参与焦点入口挑选
   （`pick_focus_addr`），混进技术栈会改变选点结果。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.entry_fingerprint import (  # noqa: E402
    classify_http_surface,
    tech_stack_tags,
)


def test_server_header():
    assert tech_stack_tags({"headers": {"Server": "nginx/1.24.0"}, "body": "ok"}) == ["nginx"]
    assert "tomcat" in tech_stack_tags({"headers": {"server": "Apache Tomcat/9.0"}, "body": ""})
    assert "iis" in tech_stack_tags({"headers": {"Server": "Microsoft-IIS/10.0"}, "body": ""})
    assert "openresty" in tech_stack_tags({"headers": {"Server": "openresty/1.25"}, "body": ""})


def test_x_powered_by_and_generator():
    assert "php" in tech_stack_tags({"headers": {"X-Powered-By": "PHP/7.4.33"}, "body": ""})
    assert "aspnet" in tech_stack_tags({"headers": {"X-Powered-By": "ASP.NET"}, "body": ""})
    assert "java" in tech_stack_tags({"headers": {"X-Powered-By": "Servlet/3.1"}, "body": ""})
    assert "wordpress" in tech_stack_tags({"headers": {"X-Generator": "WordPress 6.4"}, "body": ""})


def test_set_cookie_names():
    assert "java" in tech_stack_tags({"headers": {"Set-Cookie": "JSESSIONID=x; Path=/"}})
    assert "php" in tech_stack_tags({"headers": {"Set-Cookie": "PHPSESSID=x"}})
    assert "django" in tech_stack_tags({"headers": {"Set-Cookie": "csrftoken=x"}})
    assert "thinkphp" in tech_stack_tags({"headers": {"Set-Cookie": "think_lang=zh-cn"}})


def test_body_markers():
    assert "wordpress" in tech_stack_tags({"body": "<link href='/wp-content/a.css'>"})
    assert "wordpress" in tech_stack_tags({"body": '{"namespaces":["wp/v2"]}' })
    assert "joomla" in tech_stack_tags({"body": "/media/system/js/core.js"})
    assert "drupal" in tech_stack_tags({"body": "Drupal.settings = {}"})
    assert "spring" in tech_stack_tags({"body": "Whitelabel Error Page"})
    assert "jenkins" in tech_stack_tags({"body": "<title>Dashboard [Jenkins]"})
    assert "phpmyadmin" in tech_stack_tags({"body": "phpMyAdmin 5.2"})


def test_url_suffix_hints():
    assert "php" in tech_stack_tags({"url": "http://h/index.php?id=1"})
    assert "java" in tech_stack_tags({"url": "http://h/login.action"})
    assert "aspnet" in tech_stack_tags({"url": "http://h/page.aspx"})


def test_fail_safe_on_empty_or_bare_responses():
    """403 空响应 / 纯 JSON API 都应该抽不到，绝不能猜。"""
    assert tech_stack_tags({"status": 403, "body": ""}) == []
    assert tech_stack_tags({}) == []
    assert tech_stack_tags(None) == []
    assert tech_stack_tags({"body": '{"ok":true}'}) == []


def test_result_is_deduped_and_capped():
    res = {
        "headers": {"Server": "nginx", "X-Powered-By": "PHP/8", "Set-Cookie": "PHPSESSID=x"},
        "body": "wp-content wp-includes /media/system/js/ Drupal.settings ThinkPHP Jenkins GitLab",
        "url": "http://h/index.php",
    }
    got = tech_stack_tags(res)
    assert len(got) == len(set(got)), f"有重复：{got}"
    assert len(got) <= 8, f"没上限：{got}"


def test_does_not_pollute_capability_surfaces():
    """能力面（classify_http_surface）不许混进技术栈 token。

    两者消费方不同：能力面参与门控与焦点挑选，技术栈只做派卡/复用。
    """
    surf = classify_http_surface(b"<html>ok</html>",
                                 headers={"Server": "nginx", "X-Powered-By": "PHP/8"})
    assert "php" not in surf and "nginx" not in surf, surf


def test_touch_http_service_persists_tech_tags():
    """接线：`_touch_http_service` 必须把 tech 并进 svc 节点标签。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _touch_http_service"):]
    seg = seg[:6000]
    assert "tech_stack_tags" in seg, "没抽技术栈"
    assert "list(surf or []) + list(tech or [])" in seg, "技术栈没并进节点标签"
    # 不许污染 entry_surface（参与焦点挑选）
    assert "entry_surface = merge_surface_tags(list(ctx.entry_surface or []), surf)" in seg
