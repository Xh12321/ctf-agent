#!/usr/bin/env bash
# 一条命令验证六行读数接线没坏（真靶场前后各跑一次）。参数透传，例：./verify_readings.sh 图形码
set -euo pipefail
cd "$(dirname "$0")/../.."
exec python3 tools/local_range/verify_readings.py "$@"
