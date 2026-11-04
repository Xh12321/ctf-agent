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
# 快照还原会改文件权限位,按 index 里记录的权威 mode 恢复。
#
# 为什么用 index 而不是 HEAD 树:index 表示"下一次提交将要落地的状态"。
# 有意的改动(比如给 scripts/*.sh 补 x 位)一旦提交就写进 index,
# 之后每次快照还原都按它恢复,不会被脚本回退。
#
# 为什么必须**双向**处理:快照既可能剥掉 x 位(100755 -> 100644),
# 也可能给文件误加 x 位(100644 -> 100755)。旧实现只认 "old mode 100755",
# 漏掉第二个方向,导致 scripts/ 下的文件被"修坏"却一直显示为 modified。
git config core.fileMode true
fixed=0
while read -r mode path; do
  [ -n "$mode" ] && [ -n "$path" ] || continue
  [ -e "$path" ] || continue
  case "$mode" in
    100755) [ -x "$path" ] || { chmod +x "$path" 2>/dev/null && fixed=$((fixed+1)); } ;;
    100644) [ -x "$path" ] && { chmod -x "$path" 2>/dev/null && fixed=$((fixed+1)); } ;;
  esac
done < <(git ls-files -s 2>/dev/null | awk -F'\t' '{split($1,a," "); print a[1], $2}')
echo "[ok] 权限位恢复 $fixed 个文件"
git rev-parse --git-dir >/dev/null 2>&1 && echo "[ok] git 可用: $(git log --oneline -1 | head -c 60) ..."
