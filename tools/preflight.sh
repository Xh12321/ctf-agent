#!/usr/bin/env bash
# preflight.sh — 开题前的环境自检（每役/每沙箱重置后必跑）
# 根因(run-43340): 沙箱重置后 gdb/tshark/z3/pycryptodome/Sage 全丢,
# 而 Sage 缺失会直接导致只能纸上推理、多花时间。
# 用法: bash tools/preflight.sh [--fix]
#   --fix: 能自动装的自动装；没有 root 时**只打印精确命令**（sudo -n 探测，绝不挂起等口令）。
#          pip 自动适配 PEP 668（externally-managed 加 --break-system-packages）。
# 退出码: 0 工具链齐备 / 1 有缺件（Sage 单独提示，不计入 rc）
set -u
FIX=0; [ "${1:-}" = "--fix" ] && FIX=1
PY="${PYTHON:-python3}"

# ---- PEP 668（externally-managed）检测：Ubuntu/Debian 新版本默认禁止全局 pip ----
PEP668=0
if ls /usr/lib/python3*/EXTERNALLY-MANAGED >/dev/null 2>&1; then PEP668=1; fi
PIP_EXTRA=()
[ "$PEP668" = "1" ] && PIP_EXTRA=(--break-system-packages)

# 模块名 → pip 包名（import 名与发行名不同的那几个）
pip_name() {
  case "$1" in
    pwn) echo pwntools ;;
    z3) echo z3-solver ;;
    Crypto) echo pycryptodome ;;
    elftools) echo pyelftools ;;
    *) echo "$1" ;;
  esac
}

miss_bin=(); miss_py=()
echo "== 二进制工具 =="
for c in python3 gcc gdb strace tshark r2 upx nc curl git objdump readelf; do
  if command -v "$c" >/dev/null 2>&1; then echo "  ✓ $c"
  else echo "  ✗ $c"; miss_bin+=("$c"); fi
done
echo "== Python 库 =="
for m in pwn z3 Crypto sympy numpy mmh3 requests capstone unicorn elftools fpylll; do
  if $PY -c "import $m" 2>/dev/null; then echo "  ✓ $m"
  else echo "  ✗ $m  (pip: $(pip_name "$m"))"; miss_py+=("$m"); fi
done
echo "== radare2 说明 =="
if command -v r2 >/dev/null 2>&1; then echo "  ✓ r2 ($(r2 -v 2>/dev/null | head -1))"
else
  echo "  ✗ r2 —— 本沙箱 apt 源无 radare2 包，只能源码编译："
  echo "     git clone --depth 1 https://github.com/radareorg/radare2 && cd radare2 && ./sys/install.sh"
  echo "     缺 r2 时的替代：objdump -d / nm / strings / readelf / capstone(py)"
fi

echo "== Sage（CSIDH/格/椭圆题加速器，非必需）=="
if command -v sage >/dev/null 2>&1; then
  echo "  ✓ $(sage --version 2>/dev/null | head -1)"
elif $PY -c "import sage" 2>/dev/null; then
  echo "  ✓ python3 -c 'import sage' 可用"
else
  echo "  ✗ sage 缺失 —— Kali/本机 apt 源无 sagemath 包，且无 root 时无法 apt 安装。"
  echo "     可选安装途径（择一，均不需要本机 root）："
  echo "       1) conda/mamba:  mamba install -c conda-forge sage"
  echo "       2) 容器:         docker run --rm -it -v \$PWD:/work sagemath/sagemath"
  echo "       3) 纯 python 替代（仓库内已具备，覆盖同类攻击面）："
  echo "          tools/polygf2.py（GF(2) 多项式/噪声 CRT）、tools/dlp.py（Pohlig-Hellman/BSGS）、"
  echo "          tools/cryptolab/{csidh,gf2poly,hnp_lattice,septable}.py；见 playbooks/crypto.md §替代路线"
fi

if [ "$FIX" = "1" ]; then
  echo; echo "== 尝试修复 =="
  if [ ${#miss_bin[@]} -gt 0 ]; then
    if sudo -n true 2>/dev/null; then
      sudo apt-get install -y -q "${miss_bin[@]}" 2>&1 | tail -3
    else
      echo "  [skip] 缺 root（sudo 需要密码），未自动安装二进制。有权限时执行："
      echo "         sudo apt-get install -y ${miss_bin[*]}"
    fi
  fi
  if [ ${#miss_py[@]} -gt 0 ]; then
    pkgs=(); for m in "${miss_py[@]}"; do pkgs+=("$(pip_name "$m")"); done
    echo "  pip 安装: ${pkgs[*]}${PEP668:+（PEP 668: --break-system-packages）}"
    if ! $PY -m pip install -q "${PIP_EXTRA[@]}" "${pkgs[@]}" 2>&1 | tail -3; then
      echo "  [warn] pip 安装未全部成功。常见原因："
      echo "         · fpylll 需要 libfplll-dev + libgmp-dev（有 root: sudo apt-get install -y libfplll-dev libgmp-dev）"
      echo "         · unicorn 需要 cmake/pkg-config 编译（或等 cp3xx wheel）"
      echo "         · 有 root 时可直接用发行包：sudo apt-get install -y python3-z3 python3-unicorn python3-pyelftools python3-fpylll"
    fi
  fi
  echo "修完请重跑本脚本确认"
fi
if [ ${#miss_bin[@]} -eq 0 ] && [ ${#miss_py[@]} -eq 0 ]; then
  echo; echo "[+] 工具链齐备"; exit 0
fi
echo; echo "[!] 缺失 ${#miss_bin[@]} 个二进制 / ${#miss_py[@]} 个库（--fix 自动装；无 root 时按上面打印的命令执行）"
exit 1
