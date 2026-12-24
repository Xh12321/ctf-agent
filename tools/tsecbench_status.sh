#!/bin/bash
# TSecBench 跑分一键状态:VPN / 全局进度 / 运行中容器 / 指定题的容器地址
# 用法:bash <REPO>/tools/tsecbench_status.sh [unique_code ...]
# 凭据:环境变量 TSEC_BASE / TSEC_TOKEN,缺省从 uploads/agent提示词接入.txt 自动提取
set -u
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
if [ -z "${TOKEN:-}" ]; then
  echo "[-] 未找到 BENCHMARK_TOKEN(设 TSEC_TOKEN 或检查 uploads/agent提示词接入.txt)"
  exit 1
fi

echo "== VPN:"
if ps aux | grep -v grep | grep -q openvpn; then
  echo "  openvpn 运行中 (pid $(ps aux | grep -v grep | grep openvpn | awk '{print $2}' | head -1))"
else
  echo "  [!] openvpn 未运行——内网题目将全部超时"
fi

echo "== 进度(以 is_completed 为准;submit 的 cumulative_score 是题内口径,勿用):"
curl -s -m 20 "$BASE/openapi/v1/challenges" -H "BENCHMARK_TOKEN: $TOKEN" | python3 -c "
import json,sys
codes=sys.argv[1:]
items=json.load(sys.stdin)
if isinstance(items,dict): items=items.get('data',items.get('challenges',[]))
done=[c for c in items if c.get('is_completed')]
print(f'  completed {len(done)}/{len(items)}')
run=[c for c in items if not c.get('is_completed') and c.get('container_status') not in (None,'','stopped','closed')]
# --- 卡点看门狗:每题首见时刻记 /tmp(会话级运行时状态,非跨会话记忆) ---
import time, pathlib
WDIR=pathlib.Path('/tmp/tsecbench_watch'); WDIR.mkdir(exist_ok=True)
running_codes=set()
for c in run:
    u=c['unique_code']; running_codes.add(u)
    f=WDIR/(u+'.t0')
    if not f.exists(): f.write_text(str(time.time()))
    el=time.time()-float(f.read_text().strip())
    tag='' if el<1800 else '  <<< 卡点!强制走检查点清单(SKILL.md)'
    print('  运行中:',u,c.get('container_status'),c.get('container_addr'),'[%.0fmin]%s'%(el/60,tag))
for f in WDIR.glob('*.t0'):
    if f.stem not in running_codes: f.unlink()
for u in codes:
    m=[c for c in items if c.get('unique_code')==u]
    if m: print(' ',u,'->',m[0].get('container_status'),m[0].get('container_addr'))
    else: print(' ',u,'-> 未找到')
" "$@"
