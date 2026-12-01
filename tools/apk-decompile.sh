#!/usr/bin/env bash
# APK/HAP 反编译：优先 jadx，缺省 apktool。用法: apk-decompile.sh <file.apk> [outdir]
set -euo pipefail
A=${1:-}; O=${2:-out_apk}
[ -f "$A" ] || { echo "用法: $0 <file.apk> [outdir]"; exit 2; }
if command -v jadx >/dev/null; then
  jadx -d "$O" "$A"
elif command -v apktool >/dev/null; then
  apktool d -f -o "$O" "$A"
else
  echo "jadx/apktool 都没有"; exit 3
fi
