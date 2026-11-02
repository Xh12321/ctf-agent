#!/bin/bash
# git-repair —— 平台快照管线会在回合间对本仓库跑 filter-repo 并剥掉
# .git/config 与 refs/ 目录(凭据清理副作用),git 因此报 "not a git repository"。
# 每回合需要 git 时先跑本脚本恢复。用法: bash scripts/git-repair.sh
set -u
cd "$(dirname "$0")/.."
[ -d .git ] || { echo "[-] .git 不存在"; exit 1; }
mkdir -p .git/refs/heads .git/refs/tags
if [ ! -f .git/config ]; then
  printf '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n' > .git/config
fi
git config user.name "ctf-agent"
git config user.email "ctf-agent@local"
# 快照还原会剥执行位:按 index 恢复
git diff --name-only --diff-filter=M 2>/dev/null | while read -r f; do
  if git diff "$f" | grep -q "^old mode 100755"; then chmod +x "$f"; fi
done
git rev-parse --git-dir >/dev/null 2>&1 && echo "[ok] git 可用: $(git log --oneline -1 | head -c 60) ..."
