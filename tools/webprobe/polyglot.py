#!/usr/bin/env python3
"""polyglot —— 多重格式构造器(单文件,零依赖)。

定位:实战教训工具化。「上传点校验主格式 + 要求夹带次级格式」
题型,核心知识是**各容器格式对垃圾数据的容忍度**:

| 主格式 | 尾随数据(IEND/EOI/trailer 之后) | 前置垃圾 | 结构内嵌入 |
|---|---|---|---|
| GIF   | 容忍(trailer 0x3B 后任意)       | 不容忍 | comment 扩展块 |
| PNG   | 多数校验器容忍(IEND 后)          | 不容忍 | ancillary 块(tEXt/zTXt)夹在 IEND 前 |
| JPEG  | 容忍(EOI FFD9 后)               | 不容忍 | COM 段 / APPn 段 |
| PDF   | 容忍(%%EOF 后)                  | 1KB 内可寻 %PDF- | 任意对象流 |
| ZIP   | 容忍(EOCD 前可有前置数据)        | 容忍 | — |

最稳组合(实战一发过):**GIF/PNG/JPG 主格式 + ZIP 尾随追加**
(ZIP 读取器从文件尾找 EOCD,前置垃圾无关紧要);PNG+PDF 用 tEXt 块
结构内嵌(过「IEND 后不允许尾随」的严格校验器)。

用法:
  polyglot.py --primary gif --secondary zip --payload-file data.txt -o out.gif
  polyglot.py --primary png --secondary zip --text "secondary payload" -o out.png
  polyglot.py --primary jpg --secondary zip --payload-file x.zip -o out.jpg
  polyglot.py --primary png --secondary pdf --payload-file doc.pdf -o out.png
  polyglot.py --primary gif --secondary pdf --payload-file doc.pdf -o out.gif
  可选 --inner-name(zip 内文件名,默认 data.txt)
"""
from __future__ import annotations

import argparse
import io
import struct
import sys
import zipfile
import zlib

# PIL 预生成的 1x1 灰度最小合法 JPEG(332B),运行时零依赖
_JPEG_1x1 = bytes.fromhex(
    "ffd8ffe000104a46494600010100000100010000ffdb004300a06e788c7864a08c"
    "828cb4aaa0bef0fffff0dcdcf0ffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffc0000b080001000101"
    "011100ffc4001f0000010501010101010100000000000000000102030405060708"
    "090a0bffc400b5100002010303020403050504040000017d010203000411051221"
    "31410613516107227114328191a1082342b1c11552d1f02433627282090a161718"
    "191a25262728292a3435363738393a434445464748494a535455565758595a6364"
    "65666768696a737475767778797a838485868788898a92939495969798999aa2a3"
    "a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9"
    "dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffda0008010100003f0086bf"
    "ffd9"
)


def gif_1x1() -> bytes:
    """最小合法 GIF89a(1x1,全局色表 2 色)。"""
    return (b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x80, 0, 0) +
            bytes.fromhex("020200") +  # 全局色表
            b"\x2c" + struct.pack("<HHHHB", 0, 0, 1, 1, 0) +
            b"\x02\x02\x44\x01\x00" + b"\x3b")


def png_1x1() -> bytes:
    """最小合法 PNG(1x1,8bit 灰度)。"""
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(t: bytes, d: bytes) -> bytes:
        return (struct.pack(">I", len(d)) + t + d +
                struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00")
    return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def build_zip(payload: bytes, inner_name: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(inner_name, payload)
    return buf.getvalue()


def png_insert_text(png: bytes, keyword: str, data: bytes) -> bytes:
    """在 IEND 前插入 tEXt 块(严格校验器不吃尾随数据时的结构内嵌)。"""
    sig, rest = png[:8], png[8:]
    iend_at = rest.rfind(b"IEND")
    if iend_at < 0:
        raise ValueError("不是合法 PNG")
    before, after = rest[:iend_at - 4], rest[iend_at - 4:]

    def chunk(t: bytes, d: bytes) -> bytes:
        return (struct.pack(">I", len(d)) + t + d +
                struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF))

    text = keyword.encode() + b"\x00" + data
    return sig + before + chunk(b"tEXt", text) + after


PRIMARY = {"gif": gif_1x1, "png": png_1x1, "jpg": lambda: _JPEG_1x1}


def main() -> int:
    ap = argparse.ArgumentParser(description="多重格式(polyglot)构造器")
    ap.add_argument("--primary", required=True, choices=["gif", "png", "jpg"])
    ap.add_argument("--secondary", required=True, choices=["zip", "pdf"])
    ap.add_argument("--payload-file", help="次级格式内容文件(pdf 用本体,zip 用内嵌内容)")
    ap.add_argument("--text", help="次级内容直接给字符串(与 --payload-file 二选一)")
    ap.add_argument("--inner-name", default="data.txt", help="zip 内文件名")
    ap.add_argument("-o", "--out", required=True, help="输出文件")
    args = ap.parse_args()

    if bool(args.payload_file) == bool(args.text):
        ap.error("--payload-file 与 --text 二选一")
    payload = (open(args.payload_file, "rb").read() if args.payload_file
               else args.text.encode())

    primary = PRIMARY[args.primary]()
    if args.secondary == "zip":
        out = primary + build_zip(payload, args.inner_name)
    else:  # pdf
        if not payload.startswith(b"%PDF"):
            print("[!] 提示:payload 不以 %PDF 开头,严格校验器可能不认", file=sys.stderr)
        if args.primary == "png":
            out = png_insert_text(primary, "Comment", payload)
        else:  # gif/jpg:trailer/EOI 后直接追加
            out = primary + payload

    open(args.out, "wb").write(out)
    note = ("tEXt 结构内嵌" if (args.secondary == "pdf" and args.primary == "png")
            else "尾随追加")
    print(f"[+] {args.out} ({len(out)}B):{args.primary} 主格式 + {args.secondary}({note})")
    print(f"    验证:file {args.out};unzip -l {args.out}(zip)/grep -a %PDF {args.out}(pdf)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
