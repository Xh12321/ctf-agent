"""报告富文本白名单清洗。

报告里的 summary / finding intro 等字段来自 Agent（LLM）产出，而 LLM 的文本
又直接受题面、目标页面、抓包内容影响 —— 属于**不可信输入**。这些字段此前走
`sanitize_visible()`（只清内部泄漏标记，不做 HTML 转义），于是 finding 描述里的
`<img src=x onerror=...>` 会被原样写进 `/api/projects/{pid}/report?format=html`
（同源 `text/html`），运维打开报告即在应用 origin 下执行脚本。

这里用标准库 `html.parser` 做**白名单**清洗：允许少量排版标签，其它标签丢弃
（保留其文本），属性按白名单过滤，URL 只放行 http/https/mailto/#/相对路径，
`javascript:` / `data:` 一律丢弃，事件属性（on*）永不输出。

设计原则：宁可丢格式，不可留可执行内容。
"""
from __future__ import annotations

from html import escape
from html.parser import HTMLParser

# 允许的排版标签（报告里用得到的子集）。
_ALLOWED_TAGS = frozenset({
    "p", "br", "hr", "b", "strong", "i", "em", "u", "s", "del", "ins",
    "ul", "ol", "li", "dl", "dt", "dd", "blockquote", "pre", "code",
    "span", "div", "small", "sub", "sup", "mark",
    "h1", "h2", "h3", "h4", "h5", "h6",
    "table", "caption", "thead", "tbody", "tfoot", "tr", "th", "td",
    "a",
})

# 这些标签连同内容一起丢弃（保留会泄漏文本或引入外部资源）。
_DROP_CONTENT = frozenset({
    "script", "style", "iframe", "frame", "frameset", "object", "embed",
    "applet", "svg", "math", "template", "noscript", "form", "input",
    "button", "select", "option", "textarea", "link", "meta", "base",
    "img", "video", "audio", "source", "track", "canvas", "marquee",
})

# 不产生闭合标签的元素。
_VOID_TAGS = frozenset({"br", "hr"})

# 属性白名单：class/id 供报告样式复用，href 只给 <a>，colspan/rowspan 给表格。
_ALLOWED_ATTRS = frozenset({"class", "id", "href", "title", "colspan", "rowspan"})

_SAFE_URL_PREFIXES = ("http://", "https://", "mailto:", "#", "/", "./", "../")


def _clean_attr(name: str, value: str) -> str | None:
    """返回清洗后的属性值；不允许的属性返回 None。"""
    key = name.strip().lower()
    if key not in _ALLOWED_ATTRS or key.startswith("on"):
        return None
    raw = str(value or "")
    if key == "href":
        probe = raw.strip().lower()
        # 去掉空白与控制字符后再判定，避免 "java\tscript:" 这类绕过。
        probe = "".join(ch for ch in probe if ch.isprintable() and not ch.isspace())
        if not probe.startswith(tuple(_SAFE_URL_PREFIXES)):
            return None
        return escape(raw.strip(), quote=True)
    if key in {"class", "id"}:
        # 只留字母数字、下划线、连字符、空格；杜绝引号/尖括号/表达式。
        safe = "".join(
            ch for ch in raw if ch.isalnum() or ch in {"-", "_", " "}
        ).strip()
        return escape(safe, quote=True) if safe else None
    if key in {"colspan", "rowspan"}:
        return raw if raw.strip().isdigit() else None
    return escape(raw.strip(), quote=True)


class _Sanitizer(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self._drop_depth = 0

    def handle_starttag(self, tag: str, attrs) -> None:
        name = (tag or "").strip().lower()
        if name in _DROP_CONTENT:
            self._drop_depth += 1
            return
        if self._drop_depth:
            return
        if name not in _ALLOWED_TAGS:
            return  # 未授权标签：丢标签、留文本
        parts = [f"<{name}"]
        for key, value in attrs or []:
            cleaned = _clean_attr(str(key), value if value is not None else "")
            if cleaned is not None:
                parts.append(f' {str(key).strip().lower()}="{cleaned}"')
        if name in _VOID_TAGS:
            self.out.append("".join(parts) + ">")
        else:
            self.out.append("".join(parts) + ">")

    def handle_startendtag(self, tag: str, attrs) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        name = (tag or "").strip().lower()
        if name in _DROP_CONTENT:
            if self._drop_depth:
                self._drop_depth -= 1
            return
        if self._drop_depth:
            return
        if name in _ALLOWED_TAGS and name not in _VOID_TAGS:
            self.out.append(f"</{name}>")

    def handle_data(self, data: str) -> None:
        if self._drop_depth:
            return
        self.out.append(escape(str(data or ""), quote=False))

    def handle_comment(self, data: str) -> None:
        return  # 注释一律丢弃

    def handle_decl(self, decl: str) -> None:
        return

    def handle_pi(self, data: str) -> None:
        return

    def unknown_decl(self, data: str) -> None:
        return


def safe_html(text: object) -> str:
    """把不可信富文本清洗成白名单 HTML（保留排版，去掉一切可执行内容）。"""
    raw = "" if text is None else str(text)
    if not raw.strip():
        return ""
    parser = _Sanitizer()
    try:
        parser.feed(raw)
        parser.close()
    except Exception:
        # 解析失败时退回全量转义：安全优先。
        return escape(raw, quote=False)
    # 文本节点在 handle_data 里已逐个转义；这里只拼接，不能再转义一次
    # （否则 "1 < 2" 会变成 "1 &amp;lt; 2"）。
    return "".join(parser.out).strip()
