#!/bin/bash
# session_bootstrap —— 回合开局一键自举:git 修复 → 依赖 → 工具自检 → VPN。
# 动机(实战复盘):每回合 5-15 分钟纯运维开销(VPN/pip 重装/git-repair/
# /tmp 数据丢失),全部固化成本脚本,回合开局一条命令。
# 用法: bash <REPO>/scripts/session_bootstrap.sh [--no-vpn] [--full] [--fast]
#   --no-vpn  跳过 VPN(纯本地作业时)
#   --full    额外跑 backend 全量测试(356,较慢)
#   --fast    自检跳过慢工具 + accept_v2 只跑 1 seed（开局/CI 快检,约省 2-3 分钟）
set -u
cd "$(dirname "$0")/.."
FAIL=0
step() { echo; echo "== $1 =="; }

step "1/4 git 修复(平台快照管线剥 .git 副作用)"
bash scripts/git-repair.sh || FAIL=1

step "2/4 依赖(wheel 缓存到 ~/ctf-data/wheels,离线可装)"
WHEELS="${CTF_DATA_DIR:-$HOME/ctf-data}/wheels"
mkdir -p "$WHEELS"
# PEP 668（externally-managed）主机必须带 --break-system-packages，否则本步全失败
PEP668=0
ls /usr/lib/python3*/EXTERNALLY-MANAGED >/dev/null 2>&1 && PEP668=1
PIP_EXTRA=(); [ "$PEP668" = "1" ] && PIP_EXTRA=(--break-system-packages)
FAST=0; FULL=0; NO_VPN=0
for a in "$@"; do
  case "$a" in
    --fast) FAST=1 ;;
    --full) FULL=1 ;;
    --no-vpn) NO_VPN=1 ;;
  esac
done
# 依赖名 → import 名（不同名的那几个）；用于"已装就跳过"，避免每次开局都跑 pip 解析。
# 实测：即使依赖齐全，逐个 pip install 也要数分钟（还会在缺 python-flint 时触发源码编译）。
mod_of() {
  case "$1" in
    pycryptodome) echo Crypto ;;
    z3-solver) echo z3 ;;
    pyelftools) echo elftools ;;
    python-sat) echo pysat ;;
    python-flint) echo flint ;;
    ROPgadget) echo ropgadget ;;
    pyserial) echo serial ;;
    pysocks) echo socks ;;
    python-dateutil) echo dateutil ;;
    colored-traceback) echo colored_traceback ;;
    unix-ar) echo ar ;;
    backend/requirements.txt) echo "" ;;
    *) echo "$1" ;;
  esac
}
req_ok() {
  for m in fastapi pydantic_settings uvicorn networkx httpx jinja2 argon2 pyotp \
           cryptography packaging aiosqlite weasyprint markdown; do
    python3 -c "import $m" 2>/dev/null || return 1
  done
  return 0
}
install_one() {
  if [ "$1" = "backend/requirements.txt" ]; then
    req_ok && return 0
    timeout 300 python3 -m pip install -q "${PIP_EXTRA[@]}" -r "$1" 2>/dev/null \
      || timeout 300 python3 -m pip install -q "${PIP_EXTRA[@]}" --no-index --find-links "$WHEELS" -r "$1"
    return $?
  fi
  mod="$(mod_of "$1")"
  if [ -n "$mod" ] && python3 -c "import $mod" 2>/dev/null; then
    return 0
  fi
  timeout 240 python3 -m pip install -q "${PIP_EXTRA[@]}" "$1" 2>/dev/null \
    || timeout 240 python3 -m pip install -q "${PIP_EXTRA[@]}" --no-index --find-links "$WHEELS" "$1"
}
# 清单与 Dockerfile 对齐：沙箱重置后这些都会丢，曾经只装了后端依赖+密码核心，
# 导致 pwn/z3/mmh3/unicorn/pyelftools/fpylll 全缺（preflight 报 6 库缺失）。
for req in "backend/requirements.txt" "pycryptodome" "gmpy2" "python-flint" "numpy" "python-sat" "sympy" "capstone" "ROPgadget" "z3-solver" "mmh3" "pyelftools" "unicorn" "fpylll" "cysignals"; do
  install_one "$req" || { echo "[FAIL] $req 安装失败"; FAIL=1; }
done
# pwntools：在新 Python（如 cp314）上，pwntools 元数据排除 unicorn 2.1.4，
# 正常安装会去源码编译 unicorn 并失败。策略：wheel 优先 + --no-deps + 补运行期依赖。
if ! python3 -c "import pwn" >/dev/null 2>&1; then
  echo "[..] pwntools 安装（wheel 优先，绕开 unicorn 源码编译）"
  install_one unicorn || true
  timeout 240 python3 -m pip install -q "${PIP_EXTRA[@]}" --no-deps pwntools 2>/dev/null \
    || timeout 240 python3 -m pip install -q "${PIP_EXTRA[@]}" --no-index --find-links "$WHEELS" --no-deps pwntools
  for d in pyserial intervaltree sortedcontainers zstandard mako plumbum pysocks python-dateutil psutil colored-traceback unix-ar rpyc; do
    install_one "$d" || true
  done
fi
python3 -c "import pwn" >/dev/null 2>&1 && echo "[ok] pwntools 可用" || { echo "[FAIL] pwntools 不可用（见上）"; FAIL=1; }
# wheels 只缓存密码工具链核心(快照容量约束;backend 依赖走 PyPI,勿缓存防膨胀)
# pwn 侧小件(capstone 3.8M+ROPgadget 极小,值得离线缓存;pwntools 走 PyPI 勿缓存防膨胀)
timeout 180 python3 -m pip download -q -d "$WHEELS" pycryptodome gmpy2 python-flint numpy python-sat sympy capstone ROPgadget 2>/dev/null || true

step "3/4 工具自检(单一事实源: tools/selftest_all.sh)"
# 工具清单只在 tools/selftest_all.sh 维护一份，避免两处漂移(曾经:v2 工具只在其中一处登记)
FAST_ARG=""; [ "$FAST" = "1" ] && FAST_ARG="--fast"
bash tools/selftest_all.sh $FAST_ARG >/tmp/selftest_all.log 2>&1 || { echo "[FAIL] selftest_all 有失败项，详见 /tmp/selftest_all.log"; FAIL=1; }
head -1 /tmp/selftest_all.log     # --fast 时显示跳过数量
tail -2 /tmp/selftest_all.log
echo "[..] 能力验收 (accept_v2)"
if [ "$FAST" = "1" ]; then
  python3 tools/accept_v2.py --seeds 1 >/tmp/accept_v2.log 2>&1 && tail -1 /tmp/accept_v2.log || { echo "[FAIL] accept_v2"; FAIL=1; }
else
  python3 tools/accept_v2.py >/tmp/accept_v2.log 2>&1 && tail -1 /tmp/accept_v2.log || { echo "[FAIL] accept_v2"; FAIL=1; }
fi
if [ "$FULL" = "1" ]; then
  python3 -m pytest backend -q 2>/dev/null | tail -1 || true
fi

step "4/4 VPN(容器网)"
if [ "$NO_VPN" = "1" ]; then
  echo "(跳过)"
else
  bash tools/vpn_up.sh || FAIL=1
fi

echo
[ "$FAIL" = 0 ] && echo "[done] 自举完成,可以开工(journal.py start 记题)" \
               || echo "[done] 自举完成(有失败项,见上)"
exit $FAIL
