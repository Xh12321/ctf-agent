#!/bin/bash
# ctf-agent curl 观测 shim（P35-1，2026-11-25）
#
# ## 为什么需要它
#
# 三大试题集实测：run_cmd 10718 次里有 2740 次（26%）含 curl，而真正走
# `http_request` 的只有 3013 次。也就是说**约一半 HTTP 流量是裸 curl** ——
# 不进 http_exchanges、不触发 http_graph_land，图因此长期稀疏、信号为空，
# lesson 注入随之落空（实测 42 道题注入 0 条手法）。
#
# 现有 `parse_curl_http` 只能从 stdout 里的 `HTTP/1.1 200` 反推状态码，
# 而**只有 19% 的 curl 命令带 `-i`**；43% 的命令一条里打了多个 URL，只解析第一个。
#
# ## 这个脚本做什么
#
# 转发真实 curl（输出、退出码、stdin/stdout 语义**完全不变**），额外给 curl
# 附一个 `-D <临时文件>` 拿状态行，然后把 `{method,url,status,exit}` 追加到
# `$CTF_AGENT_HTTP_TRACE`。上层（agents/tools.py run_cmd）读这个文件补落图 +
# 写 http_exchanges。
#
# ## 纪律
#
# - **绝不影响 curl 的行为**：不改 stdout/stderr、不改退出码；用户自己带 `-D`
#   时不注入，避免覆盖他自己的 header 文件。
# - **trace 写失败一律忽略**，绝不让观测拖死作业。
# - 没有 `CTF_AGENT_HTTP_TRACE` 时直接 exec 真实 curl，零开销。
set -u

trace="${CTF_AGENT_HTTP_TRACE:-}"
shim_dir="${CTF_AGENT_SHIM_DIR:-}"

# 找真实 curl：跳过 shim 自己所在的目录，防止自递归
real=""
IFS=':' read -r -a _dirs <<< "${PATH:-}"
for d in "${_dirs[@]:-}"; do
  [ -z "$d" ] && continue
  if [ -n "$shim_dir" ] && [ "$d" = "$shim_dir" ]; then continue; fi
  if [ -x "$d/curl" ]; then real="$d/curl"; break; fi
done
if [ -z "$real" ]; then
  for c in /usr/bin/curl /bin/curl /usr/local/bin/curl; do
    [ -x "$c" ] && { real="$c"; break; }
  done
fi
[ -z "$real" ] && { echo "curl-trace: 找不到真实 curl" >&2; exit 127; }

if [ -z "$trace" ]; then
  exec "$real" "$@"
fi

method=""
has_dump=0
want_method_value=0
urls=()
for a in "$@"; do
  if [ "$want_method_value" = 1 ]; then method="$a"; want_method_value=0; continue; fi
  case "$a" in
    -X|--request) want_method_value=1 ;;
    --request=*) method="${a#*=}" ;;
    -X?*) method="${a#-X}" ;;
    -D|--dump-header) has_dump=1 ;;
    -D?*|--dump-header=*) has_dump=1 ;;
    -d|--data|--data-raw|--data-binary|--data-urlencode|-F|--form)
      [ -z "$method" ] && method="POST" ;;
    http://*|https://*) urls+=("$a") ;;
  esac
done
[ -z "$method" ] && method="GET"

hdr=""
if [ "$has_dump" = 0 ]; then
  hdr="$(mktemp "${TMPDIR:-/tmp}/ctfcurl.XXXXXXXX" 2>/dev/null)" || hdr=""
fi

if [ -n "$hdr" ]; then
  "$real" "$@" -D "$hdr"
  rc=$?
else
  "$real" "$@"
  rc=$?
fi

if [ -n "$hdr" ] && [ -f "$hdr" ]; then
  # 一条命令打多个 URL 时（实测占 43%），header 文件里会有多个状态行，按顺序配对
  mapfile -t _sts < <(grep -a '^HTTP/' "$hdr" 2>/dev/null | awk '{print $2}' | tr -dc '0-9\n')
  rm -f "$hdr" 2>/dev/null
  n=${#urls[@]}
  if [ "$n" -gt 0 ]; then
    for i in "${!urls[@]}"; do
      st=""
      if [ "${#_sts[@]}" -eq "$n" ]; then
        st="${_sts[$i]}"
      elif [ "${#_sts[@]}" -gt 0 ]; then
        st="${_sts[$((${#_sts[@]} - 1))]}"
      fi
      esc="$(printf '%s' "${urls[$i]}" | sed 's/\\/\\\\/g; s/"/\\"/g')"
      printf '{"ts":%s,"method":"%s","url":"%s","status":%s,"exit":%s}\n' \
        "$(date +%s)" "${method^^}" "$esc" "${st:-0}" "$rc" >>"$trace" 2>/dev/null
    done
  fi
fi

exit "$rc"
