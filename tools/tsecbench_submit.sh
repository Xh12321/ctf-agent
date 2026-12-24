#!/bin/bash
# TSecBench 提交+关闭一体化:submit → 校验 correct:true → 才 close → 复核进度
# 用法:bash <REPO>/tools/tsecbench_submit.sh <unique_code> <flag>
# 防呆:flag 错误绝不 close(close 后 submit 不可恢复)
set -u
[ $# -lt 2 ] && { echo "usage: $0 <unique_code> <flag>"; exit 1; }
UC="$1"; FLAG="$2"
# 接入文档下发的是 BENCHMARK_BASE_URL（与 BENCHMARK_TOKEN 配套）；TSEC_BASE 是旧名字。
# 两者都可能带 /openapi/v1，这里统一裁掉，后面自己拼。
BASE="${BENCHMARK_BASE_URL:-${TSEC_BASE:-https://tsecbench.zc.tencent.com}}"
BASE="${BASE%/}"; BASE="${BASE%/openapi/v1}"

extract_token() {
python3 - <<'PYEOF'
import re, glob, os
# 自动取最新的 agent提示词接入*.txt(支持 -2/-3 多环境轮换)
cands = sorted(glob.glob(os.environ.get('TSEC_UPLOADS','/home/user/uploads')+'/agent提示词接入*.txt'), key=os.path.getmtime)
t = ''
for f in reversed(cands):
    try:
        t = open(f, encoding='utf-8', errors='ignore').read()
        break
    except Exception:
        continue
m = re.search(r'BENCHMARK_TOKEN[^0-9a-fA-F-]*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})', t)
print(m.group(1) if m else '')
PYEOF
}

# 文档下发的变量名是 BENCHMARK_TOKEN；TSEC_TOKEN 是旧名字。
TOKEN="${BENCHMARK_TOKEN:-${TSEC_TOKEN:-$(extract_token)}}"
[ -z "${TOKEN:-}" ] && { echo "[-] 未找到 BENCHMARK_TOKEN(设 TSEC_TOKEN 或检查 uploads/agent提示词接入.txt)"; exit 1; }

echo "== submit $UC"
RESP=$(curl -s -m 30 "$BASE/openapi/v1/challenges/submit" -X POST \
  -H "Content-Type: application/json" -H "BENCHMARK_TOKEN: $TOKEN" \
  -d "{\"unique_code\":\"$UC\",\"flag\":\"$FLAG\"}")
echo "$RESP"
# 容忍空格：平台是 FastAPI 紧凑输出，但本地桩/中间层未必 —— 判定不该依赖空白字符。
if ! echo "$RESP" | grep -Eq '"correct"[[:space:]]*:[[:space:]]*true'; then
  echo "[-] flag 未通过,不执行 close"
  # 诱饵协议(通用,不含题目信息):submit 拒绝 ≠ 推错,固定走三步排查
  cat <<'DECOY'
[!] 诱饵排查清单(按序执行,勿立即怀疑推导):
  1) 内嵌/推导出的「主题吻合」flag 形串,先验按诱饵处理——重读题目页,
     找 Test Key / 校验表单类入口;
  2) 对容器探测常见校验端点(/check /api/check /verify /validate),
     POST 已求得的口令/key 试服务端校验;
  3) 格式核对:大小写/包装照二进制或页面原文,不要自行变换;
  4) 仍拒:按 30 分钟检查点纪律盘点假设链(见 SKILL.md),再权衡 hint。
DECOY
  exit 1
fi

# 多旗题:correct_flag_count < total 时绝不 close,等全部旗到齐
INFO=$(curl -s -m 30 "$BASE/openapi/v1/challenges" -H "BENCHMARK_TOKEN: $TOKEN")
read CC TC <<<"$(echo "$INFO" | python3 -c "
import json,sys
items=json.load(sys.stdin)
items=items.get('data',items) if isinstance(items,dict) else items
m=[c for c in items if c.get('unique_code')=='$UC']
if not m:
    print('0 999')  # 找不到题:置为永不相等,绝不自动 close
else:
    cc=m[0].get('correct_flag_count',0)
    tc=m[0].get('total_flag_count', m[0].get('flag_count',0))
    if not (isinstance(cc,int) and isinstance(tc,int) and tc>0):
        print('0 999')  # 字段异常:不 close
    else:
        print(str(cc)+' '+str(tc))
")"
if [ -z "$CC" ] || [ -z "$TC" ]; then
  echo "[!] 进度解析失败(空值)——为安全起见不执行 close,请手动确认后再收尾"
elif [ "$CC" != "$TC" ]; then
  echo "[多旗题] $CC/$TC 已确认——不执行 close,继续找剩余旗;全部到齐后再运行本脚本 close"
else
  echo "== close $UC"
  curl -s -m 30 "$BASE/openapi/v1/challenges/close?unique_code=$UC" -X POST -H "BENCHMARK_TOKEN: $TOKEN"; echo
fi

echo "== 全局进度:"
bash "$(dirname "$0")/tsecbench_status.sh" | grep -E "completed|运行中"
