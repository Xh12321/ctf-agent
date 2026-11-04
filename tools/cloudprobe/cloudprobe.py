#!/usr/bin/env python3
"""cloudprobe —— 对象存储/云平面侦察(S3 兼容 + Azure Blob,单文件)。

定位:云题/云资产的「桶-对象」三层枚举与读取。webprobe 解决 Web 交互,
本工具解决对象存储协议本身:列举(ListBuckets/ListObjects/List Blobs)、
读取(Get),支持匿名、SAS 与 SigV4 签名三种鉴权形态。

用法:
  # S3 兼容(MinIO/Riot/真 S3 path-style):
  cloudprobe.py s3buckets <base> [--ak K --sk S]
  cloudprobe.py s3ls <base> <bucket> [--prefix P] [--ak K --sk S] [--max N]
  cloudprobe.py s3get <base> <bucket> <key> [--ak K --sk S]
  # Azure Blob(容器级 SAS):
  cloudprobe.py azls <base> <container> --sas TOK [--prefix P]
  cloudprobe.py azget <base> <container> <blob> --sas TOK

  <base> 形如 http://10.0.0.1:9000 或 http://host/devstoreaccount1
  (Azure 模拟器/带账户前缀的网关,账户路径直接含在 base 里)。

输出:一行一对象 `key<TAB>size`(grep/管道友好);get 直出 body。
错误:远端 XML <Code> 优先打到 stderr(AuthorizationFailure /
BlobNotFound / AccessDenied / NoSuchBucket...),退出码 1。

纪律:
  - 仅用于已授权目标;
  - 桶内容(README/runbook/清单)信息密度高于桶名盲猜,列举优先;
  - 签名密钥从环境/参数读,不落盘、不入仓库。
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import hmac
import sys
import xml.etree.ElementTree as ET

try:
    import requests
except ImportError:  # pragma: no cover
    print("cloudprobe.py needs `requests`", file=sys.stderr)
    sys.exit(2)

UA = "cloudprobe/1.0"


# ---------------------------------------------------------------- SigV4 ----

def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4_headers(method: str, url: str, params: dict[str, str],
                  ak: str, sk: str, *, region: str = "us-east-1",
                  service: str = "s3") -> dict[str, str]:
    """AWS Signature V4(GET,空 body)。MinIO/S3 通用。"""
    host = url.split("/")[2]
    amzdate = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    datestamp = amzdate[:8]
    payload_hash = hashlib.sha256(b"").hexdigest()

    canon_q = "&".join(f"{k}={_uri_enc(str(v))}" for k, v in sorted(params.items()))
    canon_req = "\n".join([
        method, "/", canon_q,
        f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amzdate}\n",
        "host;x-amz-content-sha256;x-amz-date",
        payload_hash,
    ])
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope,
                     hashlib.sha256(canon_req.encode()).hexdigest()])
    k = _hmac(("AWS4" + sk).encode(), datestamp)
    for part in (region, service, "aws4_request"):
        k = _hmac(k, part)
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return {
        "Authorization": (f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
                          f"SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
                          f"Signature={sig}"),
        "x-amz-date": amzdate,
        "x-amz-content-sha256": payload_hash,
    }


def _uri_enc(s: str) -> str:
    from urllib.parse import quote
    return quote(s, safe="-_.~")


# ----------------------------------------------------------------- core ----

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _iter_local(root, local: str):
    """命名空间无关的迭代(真 S3/Azure 响应都带 xmlns)。"""
    for el in root.iter():
        if _local(el.tag) == local:
            yield el


def _findtext_local(el, local: str) -> str | None:
    for c in el:
        if _local(c.tag) == local:
            return c.text
    return None


def _xml_code(body: str) -> str | None:
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    for el in _iter_local(root, "Code"):
        return el.text
    return None


def _get(url: str, params: dict[str, str], headers: dict | None, timeout: float):
    r = requests.get(url, params=params, headers=headers or {},
                     timeout=timeout, allow_redirects=False)
    return r.status_code, r.text


def _fail(op: str, status: int, body: str) -> None:
    code = _xml_code(body) or "?"
    snip = " ".join((body or "").split())[:160]
    print(f"[cloudprobe] {op} 失败: HTTP {status} <Code>{code}</Code> {snip}",
          file=sys.stderr)
    sys.exit(1)


# ------------------------------------------------------------- S3 兼容 ----

def s3buckets(base: str, ak: str, sk: str, timeout: float) -> None:
    params: dict[str, str] = {}
    headers = sigv4_headers("GET", base.rstrip("/") + "/", params, ak, sk) if ak else None
    st, body = _get(base.rstrip("/") + "/", params, headers, timeout)
    if st != 200:
        _fail("s3buckets", st, body)
    root = ET.fromstring(body)
    names = [_findtext_local(b, "Name") for b in _iter_local(root, "Bucket")]
    for n in names:
        if n:
            print(n)
    print(f"# s3buckets: {len(names)} buckets", file=sys.stderr)


def s3ls(base: str, bucket: str, prefix: str, ak: str, sk: str,
         max_items: int, timeout: float) -> None:
    url = f"{base.rstrip('/')}/{bucket}/"
    token = ""
    total = 0
    while True:
        params: dict[str, str] = {"list-type": "2"}
        if prefix:
            params["prefix"] = prefix
        if token:
            params["continuation-token"] = token
        headers = sigv4_headers("GET", url, params, ak, sk) if ak else None
        st, body = _get(url, params, headers, timeout)
        if st != 200:
            _fail("s3ls", st, body)
        root = ET.fromstring(body)
        for c in _iter_local(root, "Contents"):
            print(f"{_findtext_local(c, 'Key')}\t{_findtext_local(c, 'Size')}")
            total += 1
            if total >= max_items:
                print(f"# s3ls: {total} (达 --max 截断)", file=sys.stderr)
                return
        truncated = (_findtext_local(root, "IsTruncated") or "").lower() == "true"
        token = _findtext_local(root, "NextContinuationToken") or ""
        if not truncated or not token:
            break
    print(f"# s3ls: {total} objects in {bucket}", file=sys.stderr)


def s3get(base: str, bucket: str, key: str, ak: str, sk: str, timeout: float) -> None:
    url = f"{base.rstrip('/')}/{bucket}/{key}"
    headers = sigv4_headers("GET", url, {}, ak, sk) if ak else None
    st, body = _get(url, {}, headers, timeout)
    if st != 200:
        _fail("s3get", st, body)
    sys.stdout.write(body)


# --------------------------------------------------------- Azure Blob ----

def _sas_params(sas: str) -> dict[str, str]:
    from urllib.parse import parse_qsl
    return dict(parse_qsl(sas, keep_blank_values=True)) if sas else {}


def azls(base: str, container: str, sas: str, prefix: str, timeout: float) -> None:
    url = f"{base.rstrip('/')}/{container}"
    # SAS 键并入查询(与 restype/comp 共存,签名只覆盖 se/sp/sv/ss/srt/sig)
    params: dict[str, str] = {"restype": "container", "comp": "list"}
    if prefix:
        params["prefix"] = prefix
    params.update(_sas_params(sas))
    st, body = _get(url, params, {"User-Agent": UA}, timeout)
    if st != 200:
        _fail("azls", st, body)
    root = ET.fromstring(body)
    n = 0
    for b in _iter_local(root, "Blob"):
        name = _findtext_local(b, "Name")
        size = "-"
        for child in b:
            if _local(child.tag) == "Properties":
                size = _findtext_local(child, "Content-Length") or "-"
        print(f"{name}\t{size}")
        n += 1
    print(f"# azls: {n} blobs in {container}", file=sys.stderr)


def azget(base: str, container: str, blob: str, sas: str, timeout: float) -> None:
    url = f"{base.rstrip('/')}/{container}/{blob}"
    st, body = _get(url, _sas_params(sas), {"User-Agent": UA}, timeout)
    if st != 200:
        _fail("azget", st, body)
    sys.stdout.write(body)


# ---------------------------------------------------------------- main ----

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cloudprobe",
                                 description="对象存储/云平面侦察")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, help_ in (("s3buckets", "ListBuckets(S3 兼容)"),
                        ("s3ls", "ListObjects v2(path-style)"),
                        ("s3get", "GetObject"),
                        ("azls", "Azure List Blobs"),
                        ("azget", "Azure Get Blob")):
        p = sub.add_parser(name, help=help_)
        p.add_argument("base", help="基 URL(含可选账户路径)")
        if name in ("s3ls", "s3get"):
            p.add_argument("bucket")
        if name in ("azls", "azget"):
            p.add_argument("container")
            p.add_argument("--sas", default="", help="SAS token(不含?)")
        if name == "s3ls":
            p.add_argument("--prefix", default="")
            p.add_argument("--max", type=int, default=5000)
        if name == "azls":
            p.add_argument("--prefix", default="")
        if name == "s3get":
            p.add_argument("key")
        if name == "azget":
            p.add_argument("blob")
        if name.startswith("s3"):
            p.add_argument("--ak", default="", help="access key(SigV4)")
            p.add_argument("--sk", default="", help="secret key(SigV4)")
        p.add_argument("--timeout", type=float, default=10)

    a = ap.parse_args(argv)
    if a.cmd == "s3buckets":
        s3buckets(a.base, a.ak, a.sk, a.timeout)
    elif a.cmd == "s3ls":
        s3ls(a.base, a.bucket, a.prefix, a.ak, a.sk, a.max, a.timeout)
    elif a.cmd == "s3get":
        s3get(a.base, a.bucket, a.key, a.ak, a.sk, a.timeout)
    elif a.cmd == "azls":
        azls(a.base, a.container, a.sas, a.prefix, a.timeout)
    else:
        azget(a.base, a.container, a.blob, a.sas, a.timeout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
