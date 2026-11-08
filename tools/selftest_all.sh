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
  "mine.py"          "decomp.py"    "entropy.py"     "search.py"
  "gate.py"          "thrash.py"     "transport.py"
  "disasm.py"        "binmodel.py"   "scheduler.py"  "regress.py"
  "spec.py"          "dataaudit.py"  "relations.py"  "board.py"     "jailmodel.py" "flagscan.py" "dlp.py"      "webprobe.py" "dotnetmeta.py" "fpabs.py" "macwin.py" "conncheck.py"
  # --- 载荷落地/绕过/对象图/响应取证（把"手搓"固化成命令）---
  "escapechain.py"   "bytepass.py"   "objgraph.py"   "respforensics.py"
  "route.py"         "selfpoison.py"
  # --- 子目录工具与 `selftest` 子命令式工具（覆盖率补齐）---
  "binsecrets/cipher_sweep.py"
  "binsecrets/fnv32_mitm.py"
  "binsecrets/gopclntab.py"
  "brute/http_brute.py"
  "brute/login_bypass.py"
  "cryptolab/cipherlab.py"
  "cryptolab/csidh.py"
  "cryptolab/gf2poly.py"
  "cryptolab/hnp_lattice.py"
  "cryptolab/netclient.py"
  "cryptolab/spn_break.py"
  "cryptolab/septable.py"
  "coarsebisect.py"
  "cryptolab/spn_probe.py"
  "pcap_extract.py"
  "protocol/calib.py"
  "protocol/query.py"
  "templates/el_inject_gen.py"
  "webprobe/cmdprobe.py"
  "webprobe/diffuzz.py"
  "webprobe/fastcgi.py"
  "webprobe/paramtriage.py"
  "webprobe/phpgadget.py"
  "webprobe/themename.py"
  "webprobe/reflect_sink.py"
  "webprobe/objid_fuzz.py"
  "webprobe/header_identity.py"
  "webprobe/include_probe.py"
  "oracle_num.py"
  "webprobe/method_matrix.py"
  "webprobe/param_names.py"
  "webprobe/wizard.py"
  "webprobe/secondorder.py"
  "webprobe/race.py"
  "webprobe/sinkpreflight.py"
  "dbg.py"
  "rop.py"
  "patch.py"
  "triage.py"
  "obs.py"
  "gore.py"
  "kbfind.py"
  "slab.py"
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
  if [ $rc -ne 0 ]; then                       # 兼容 `selftest` 子命令式工具
    out2="$("$PY" "$f" selftest 2>&1)"; rc2=$?
    if [ $rc2 -eq 0 ]; then out="$out2"; rc=0; fi
  fi
  n=$((n+1))
  if [ $rc -ne 0 ]; then fail=$((fail+1)); fi
  last="$(printf '%s\n' "$out" | tail -1 | cut -c1-64)"
  printf "%-26s %-4s %s\n" "$t" "$rc" "${last:-（无输出）}"
done
printf -- "------------------------------------------------------------\n"
echo "共 $n 个工具，失败 $fail 个"
[ "$fail" -eq 0 ] && echo "环境自检通过" || echo "有工具未通过，先修上表的红色项再开题"
exit $([ "$fail" -eq 0 ] && echo 0 || echo 1)
