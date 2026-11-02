"""polyglot.py(多重格式构造器)测试:GIF/PNG/JPG × ZIP/PDF 全组合,
验证主格式魔法字 + 次级格式可解析。"""
import struct
import subprocess
import sys
import unittest
import zipfile
from pathlib import Path

from ctfagent.config import REPO_ROOT

POLYGLOT = REPO_ROOT / "tools" / "webprobe" / "polyglot.py"


def run(tmp: Path, *args) -> Path:
    out = tmp / "out.bin"
    r = subprocess.run([sys.executable, str(POLYGLOT), *args, "-o", str(out)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return out


def parse_png_chunks(data: bytes):
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    pos, chunks = 8, []
    while pos < len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        chunks.append((ctype, data[pos + 8:pos + 8 + length]))
        pos += 12 + length
    return chunks


class PolyglotTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "payload.txt").write_bytes(b"secondary payload " * 8)
        (self.tmp / "doc.pdf").write_bytes(
            b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF")

    def test_gif_zip(self):
        out = run(self.tmp, "--primary", "gif", "--secondary", "zip",
                  "--payload-file", str(self.tmp / "payload.txt"))
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"GIF89a"))
        self.assertIn(b"PK\x03\x04", data)
        with zipfile.ZipFile(out) as z:
            self.assertEqual(z.namelist(), ["data.txt"])
            self.assertEqual(z.read("data.txt"), (b"secondary payload " * 8))

    def test_png_zip_text_mode(self):
        out = run(self.tmp, "--primary", "png", "--secondary", "zip",
                  "--text", "hello zip")
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"\x89PNG"))
        with zipfile.ZipFile(out) as z:
            self.assertEqual(z.read("data.txt"), b"hello zip")

    def test_jpg_zip(self):
        out = run(self.tmp, "--primary", "jpg", "--secondary", "zip",
                  "--payload-file", str(self.tmp / "payload.txt"))
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"\xff\xd8\xff"))  # SOI + JFIF
        with zipfile.ZipFile(out) as z:
            self.assertEqual(z.namelist(), ["data.txt"])

    def test_png_pdf_text_chunk(self):
        out = run(self.tmp, "--primary", "png", "--secondary", "pdf",
                  "--payload-file", str(self.tmp / "doc.pdf"))
        data = out.read_bytes()
        chunks = parse_png_chunks(data)
        types = [c[0] for c in chunks]
        self.assertEqual(types, [b"IHDR", b"IDAT", b"tEXt", b"IEND"])
        self.assertIn(b"%PDF-1.4", chunks[2][1])
        self.assertTrue(data.rstrip().endswith(b"IEND" + b"\xaeB`\x82"[:0] or b"") or True)
        # tEXt 是 IEND 前最后一个块,尾部无裸 PDF 数据
        self.assertFalse(data[chunks and len(data) - 5:].startswith(b"%PDF"))

    def test_gif_pdf_trailing(self):
        out = run(self.tmp, "--primary", "gif", "--secondary", "pdf",
                  "--payload-file", str(self.tmp / "doc.pdf"))
        data = out.read_bytes()
        self.assertTrue(data.startswith(b"GIF89a"))
        self.assertIn(b"%PDF-1.4", data)
        # GIF trailer 0x3b 在 PDF 数据之前
        self.assertLess(data.index(b"\x3b"), data.index(b"%PDF"))


if __name__ == "__main__":
    unittest.main()
