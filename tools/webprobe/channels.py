#!/usr/bin/env python3
"""channels —— HTTP 请求编码通道矩阵(单文件,可 import)。

定位:WAF/网关只按「某一种解析方式」扫描请求体时,换一种传输编码即可让
同一 payload 穿透(实战:gzip 请求体过 API 网关,后端解压后照常
注入)。本模块把 6 种通道统一成一个函数,供 waffp --channels 与
login_bypass 等工具复用:

  urlencode   基线:application/x-www-form-urlencoded
  multipart   multipart/form-data(PHP/Flask 均原生解析)
  chunked     Transfer-Encoding: chunked(原始手写分块)
  gzip        Content-Encoding: gzip + 压缩后的 urlencoded 体
  get         参数进查询串(POST 面的 GET 通道;PHP $_REQUEST 兜底)
  hpp         同名参数重复(WAF 扫首个,后端取末个——两者顺序都试)
  dblenc      值双重 URL 编码(%27 → %2527;WAF 解一层后端再解一层)

仅用于已授权测试。
"""
import gzip as _gzip
import http.client
import urllib.parse

try:
    import requests
except ImportError:  # pragma: no cover
    raise SystemExit("channels.py needs `requests`")

CHANNELS = ("urlencode", "multipart", "chunked", "gzip", "get", "hpp", "dblenc")


def _parse_host(url):
    u = urllib.parse.urlsplit(url)
    return u.hostname, u.port or (443 if u.scheme == "https" else 80), u.path or "/"


def send_channel(sess: requests.Session, url: str, fields: dict, channel: str,
                 timeout: float = 12) -> tuple[int, int, str]:
    """经指定通道把 fields 发到 url。返回 (status, body_len, err_or_'')。"""
    try:
        if channel == "urlencode":
            r = sess.post(url, data=fields, timeout=timeout, allow_redirects=False)
            return r.status_code, len(r.text), ""
        if channel == "multipart":
            r = sess.post(url, files={k: (None, v) for k, v in fields.items()},
                          timeout=timeout, allow_redirects=False)
            return r.status_code, len(r.text), ""
        if channel == "gzip":
            body = urllib.parse.urlencode(fields).encode()
            r = sess.post(url, data=_gzip.compress(body),
                          headers={"Content-Type": "application/x-www-form-urlencoded",
                                   "Content-Encoding": "gzip"},
                          timeout=timeout, allow_redirects=False)
            return r.status_code, len(r.text), ""
        if channel == "get":
            r = sess.get(url, params=fields, timeout=timeout, allow_redirects=False)
            return r.status_code, len(r.text), ""
        if channel == "hpp":
            # 同名参数两份:干净在前、载荷在后(后端取末个/首个两种实现都存在,
            # 干净在前时取首个的后端会忽略载荷——所以再发一次反序)
            pairs = []
            for k, v in fields.items():
                pairs.append((k, "cleanvalue"))
                pairs.append((k, v))
            r = sess.post(url, data=pairs, timeout=timeout, allow_redirects=False)
            if r.status_code >= 400:  # 反序再试
                pairs2 = [(k, v) for k, v in fields.items()]
                pairs2 += [(k, "cleanvalue") for k in fields]
                r = sess.post(url, data=pairs2, timeout=timeout, allow_redirects=False)
            return r.status_code, len(r.text), ""
        if channel == "dblenc":
            enc = {k: urllib.parse.quote(urllib.parse.quote(v, safe=""), safe="")
                   for k, v in fields.items()}
            r = sess.post(url, data=enc, timeout=timeout, allow_redirects=False)
            return r.status_code, len(r.text), ""
        if channel == "chunked":
            host, port, path = _parse_host(url)
            body = urllib.parse.urlencode(fields)
            chunks = "".join(f"{len(c):x}\r\n{c}\r\n" for c in
                             (body[i:i + 7] for i in range(0, len(body), 7))) + "0\r\n\r\n"
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request("POST", path, body=chunks.encode(), headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Transfer-Encoding": "chunked"})
            resp = conn.getresponse()
            data = resp.read()
            conn.close()
            return resp.status, len(data), ""
    except Exception as e:
        return 0, 0, f"{type(e).__name__}: {e}"
    return 0, 0, f"unknown channel {channel}"


def probe_channels(sess, url, fields, payload_is_blocked, timeout=12):
    """对一个已知被拦 payload 逐通道重发,返回 [(channel, status, note)]。

    payload_is_blocked(status) -> bool:判 status 是否仍是拦截态(通常 403)。
    """
    out = []
    for ch in CHANNELS:
        st, blen, err = send_channel(sess, url, fields, ch, timeout)
        if err:
            out.append((ch, 0, f"ERR {err}"))
        elif payload_is_blocked(st):
            out.append((ch, st, "仍拦"))
        else:
            out.append((ch, st, f"穿透!({blen}B)"))
    return out
