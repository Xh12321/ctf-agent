#!/bin/bash
# session_bootstrap —— 回合开局一键自举:git 修复 → 依赖 → 工具自检 → VPN。
# 动机(实战复盘):每回合 5-15 分钟纯运维开销(VPN/pip 重装/git-repair/
# /tmp 数据丢失),全部固化成本脚本,回合开局一条命令。
# 用法: bash <REPO>/scripts/session_bootstrap.sh [--no-vpn] [--full]
#   --no-vpn  跳过 VPN(纯本地作业时)
#   --full    额外跑 backend 全量测试(324,较慢)
set -u
cd "$(dirname "$0")/.."
FAIL=0
step() { echo; echo "== $1 =="; }

step "1/4 git 修复(平台快照管线剥 .git 副作用)"
bash scripts/git-repair.sh || FAIL=1

step "2/4 依赖(wheel 缓存到 ~/ctf-data/wheels,离线可装)"
WHEELS="${CTF_DATA_DIR:-$HOME/ctf-data}/wheels"
mkdir -p "$WHEELS"
install_one() {
  if [ -f "$1" ]; then
    python3 -m pip install -q -r "$1" 2>/dev/null \
      || python3 -m pip install -q --no-index --find-links "$WHEELS" -r "$1"
  else
    python3 -m pip install -q "$1" 2>/dev/null \
      || python3 -m pip install -q --no-index --find-links "$WHEELS" "$1"
  fi
}
for req in "backend/requirements.txt" "pycryptodome" "gmpy2" "python-flint" "numpy" "python-sat" "sympy" "capstone" "ROPgadget"; do
  install_one "$req" || { echo "[FAIL] $req 安装失败"; FAIL=1; }
done
# wheels 只缓存密码工具链核心(快照容量约束;backend 依赖走 PyPI,勿缓存防膨胀)
# pwn 侧小件(capstone 3.8M+ROPgadget 极小,值得离线缓存;pwntools 走 PyPI 勿缓存防膨胀)
python3 -m pip download -q -d "$WHEELS" pycryptodome gmpy2 python-flint numpy python-sat sympy capstone ROPgadget 2>/dev/null || true

step "3/4 工具自检(单一事实源: tools/selftest_all.sh)"
# 工具清单只在 tools/selftest_all.sh 维护一份，避免两处漂移(曾经:v2 工具只在其中一处登记)
bash tools/selftest_all.sh >/tmp/selftest_all.log 2>&1 || { echo "[FAIL] selftest_all 有失败项，详见 /tmp/selftest_all.log"; FAIL=1; }
tail -2 /tmp/selftest_all.log
echo "[..] 能力验收 (accept_v2)"
python3 tools/accept_v2.py >/tmp/accept_v2.log 2>&1 && tail -2 /tmp/accept_v2.log || { echo "[FAIL] accept_v2"; FAIL=1; }
if [ "${*:-}" = "--full" ] || [[ "${*:-}" == *--full* ]]; then
  python3 -m pytest backend -q 2>/dev/null | tail -1 || true
fi

step "4/4 VPN(容器网)"
if [[ "${*:-}" == *--no-vpn* ]]; then
  echo "(跳过)"
else
  bash tools/vpn_up.sh || FAIL=1
fi

echo
[ "$FAIL" = 0 ] && echo "[done] 自举完成,可以开工(journal.py start 记题)" \
               || echo "[done] 自举完成(有失败项,见上)"
exit $FAIL
