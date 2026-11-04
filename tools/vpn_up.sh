#!/bin/bash
# vpn_up —— 容器网 VPN 自愈(沙箱重置后 openvpn 进程消失/PATH 变化)
# 用法: bash <REPO>/tools/vpn_up.sh [config路径]
# 原理: tun0 存活即退出;否则 sudo -n openvpn --daemon 重连并轮询。
# 配置发现:指定 > uploads 全部 vpn_config*(mtime 降序逐个尝试直到 tun0 活
# —— 教训:只取最新 mtime 会踩中坏配置文件占新 mtime 的坑)。
set -u

up() { ip addr show tun0 2>/dev/null | grep -q inet; }

if up; then
  echo "[ok] tun0 已在线: $(ip -4 addr show tun0 | grep -oP 'inet \S+')"
  exit 0
fi

if [ -n "${1:-}" ]; then
  CANDS=("$1")
else
  mapfile -t CANDS < <(ls -t "${TSEC_UPLOADS:-/home/user/uploads}"/vpn_config*.txt 2>/dev/null || true)
fi
[ ${#CANDS[@]} -eq 0 ] && { echo "[-] 未找到 VPN 配置(uploads/vpn_config*.txt)"; exit 1; }

# 深度重置连二进制都丢:先尝试安装(沙箱有网)
if ! command -v openvpn >/dev/null 2>&1 && [ ! -x /usr/sbin/openvpn ]; then
  echo "[*] openvpn 二进制缺失,apt 安装…"
  sudo -n apt-get install -y openvpn >/dev/null 2>&1 || true
fi
if ! command -v openvpn >/dev/null 2>&1 && [ -x /usr/sbin/openvpn ]; then
  export PATH="$PATH:/usr/sbin"
fi

for CFG in "${CANDS[@]}"; do
  [ -f "$CFG" ] || continue
  echo "[*] tun0 掉线,尝试 $CFG …"
  sudo -n openvpn --config "$CFG" --daemon --log /tmp/openvpn_reconnect.log 2>/dev/null \
    || sudo -n /usr/sbin/openvpn --config "$CFG" --daemon --log /tmp/openvpn_reconnect.log
  for i in $(seq 1 30); do
    sleep 2
    if up; then
      echo "[ok] tun0 恢复(用 $CFG): $(ip -4 addr show tun0 | grep -oP 'inet \S+')"
      exit 0
    fi
  done
  echo "[*] $CFG 60s 未恢复,换下一个配置(日志: tail -5 /tmp/openvpn_reconnect.log)"
  sudo -n pkill -f "openvpn.*$(basename "$CFG")" 2>/dev/null
done
echo "[-] 全部配置均未恢复 tun0,查日志: tail -20 /tmp/openvpn_reconnect.log"
exit 1
