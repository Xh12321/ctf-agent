#!/usr/bin/env bash
# 加密 zip 明文攻击（bkcrack）。用法: zipcrack.sh <enc.zip> <已知明文文件>
set -euo pipefail
Z=${1:-}; P=${2:-}
[ -f "$Z" ] && [ -f "$P" ] || { echo "用法: $0 <enc.zip> <known_plaintext_file>"; exit 2; }
command -v bkcrack >/dev/null || { echo "bkcrack 缺失"; exit 3; }
INNER=$(unzip -Z1 "$Z" | head -1)
echo "[zipcrack] 内层文件: $INNER ；已知明文: $P"
bkcrack -C "$Z" -c "$INNER" -p "$P"
