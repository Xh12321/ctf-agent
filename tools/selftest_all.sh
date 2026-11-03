#!/usr/bin/env bash
# selftest_all.sh —— 新环境自检：逐个跑工具的 --selftest，输出一张表。
# 用法: bash <REPO>/tools/selftest_all.sh [工具名...]
#   无参数 = 跑全部登记工具；只有 rc!=0 才会让总退出码非 0。
# 环境缺失（binutils/gcc/pycryptodome 等）时工具应"自检通过 + 明确 SKIP"或给出安装提示，
# 而不是崩栈——本脚本就是用来验证这一点的。
set -u
REPO="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
command -v "$PY" >/dev/null || { echo "找不到 $PY"; exit 127; }

# 登记的工具（工具名:相对 tools/ 的路径）
TOOLS=(
  "oracle.py"        "polygf2.py"    "rsaoracle.py"   "integral.py"
  "binleak.py"       "ciphertable.py" "fmtstr.py"     "fstringgen.py"
  "budget.py"        "metrics.py"    "infotheory.py"  "keyblob.py"
  "fingerprint.py"   "blobfit.py"    "checkdiff.py"   "equiv.py"
  "journal.py"       "cryptolab/spnkit.py"
)

if [ "$#" -gt 0 ]; then
  TOOLS=("$@")
fi

printf "%-26s %-4s %s\n" "工具" "rc" "结果"
printf -- "------------------------------------------------------------\n"
fail=0; n=0
for t in "${TOOLS[@]}"; do
  f="$REPO/tools/$t"
  [ -f "$f" ] || { printf "%-26s %-4s %s\n" "$t" "-" "文件不存在"; fail=$((fail+1)); continue; }
  out="$("$PY" "$f" --selftest 2>&1)"; rc=$?
  n=$((n+1))
  if [ $rc -ne 0 ]; then fail=$((fail+1)); fi
  last="$(printf '%s\n' "$out" | tail -1 | cut -c1-64)"
  printf "%-26s %-4s %s\n" "$t" "$rc" "${last:-（无输出）}"
done
printf -- "------------------------------------------------------------\n"
echo "共 $n 个工具，失败 $fail 个"
[ "$fail" -eq 0 ] && echo "环境自检通过" || echo "有工具未通过，先修上表的红色项再开题"
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
