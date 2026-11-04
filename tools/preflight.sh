#!/usr/bin/env bash
# preflight.sh — 开题前的环境自检（每役/每沙箱重置后必跑）
# 根因(run-43340): 沙箱重置后 gdb/tshark/z3/pycryptodome/Sage 全丢,
# 而 Sage 缺失会直接导致只能纸上推理、多花时间。
# 用法: bash tools/preflight.sh [--fix]
set -u
FIX=0; [ "${1:-}" = "--fix" ] && FIX=1
miss_bin=(); miss_py=()
echo "== 二进制工具 =="
for c in python3 gcc gdb strace tshark r2 upx nc curl git objdump readelf; do
  if command -v "$c" >/dev/null 2>&1; then echo "  ✓ $c"
  else echo "  ✗ $c"; miss_bin+=("$c"); fi
done
echo "== Python 库 =="
for m in pwn z3 Crypto sympy numpy mmh3 requests capstone unicorn elftools fpylll; do
  if python3 -c "import $m" 2>/dev/null; then echo "  ✓ $m"
  else echo "  ✗ $m"; miss_py+=("$m"); fi
done
echo "== radare2 说明 =="
if command -v r2 >/dev/null 2>&1; then echo "  ✓ r2 ($(r2 -v 2>/dev/null | head -1))"
else
  echo "  ✗ r2 —— 本沙箱 apt 源无 radare2 包，只能源码编译："
  echo "     git clone --depth 1 https://github.com/radareorg/radare2 && cd radare2 && ./sys/install.sh"
  echo "     缺 r2 时的替代：objdump -d / nm / strings / readelf / capstone(py)"
fi

echo "== Sage（CSIDH/格/椭圆题必需）=="
if command -v sage >/dev/null 2>&1; then echo "  ✓ $(sage --version 2>/dev/null | head -1)"
else echo "  ✗ sage 缺失 —— CSIDH/Coppersmith 类题将无法本地复现，必须改用纯 python 替代(见 crypto.md §替代路线)"; fi

if [ "$FIX" = "1" ]; then
  echo; echo "== 尝试修复 =="
  [ ${#miss_bin[@]} -gt 0 ] && sudo apt-get install -y -q "${miss_bin[@]}" 2>&1 | tail -3
  [ ${#miss_py[@]} -gt 0 ] && pip install -q "${miss_py[@]}" 2>&1 | tail -3
  echo "修完请重跑本脚本确认"
fi
[ ${#miss_bin[@]} -eq 0 ] && [ ${#miss_py[@]} -eq 0 ] && echo && echo "[+] 工具链齐备" && exit 0
echo; echo "[!] 缺失 ${#miss_bin[@]} 个二进制 / ${#miss_py[@]} 个库（用 --fix 自动装）"
exit 1
