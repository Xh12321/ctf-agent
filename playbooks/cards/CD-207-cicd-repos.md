# CD-207 研发平台：代码仓库 → 流水线 → 部署环境

- **触发条件**
  - 目标出现 GitLab/Gitea/Gogs/Jenkins/Sonar/Nexus/Harbor 等界面；
  - Web 根目录或子路径有 `.git/`、`.svn/`、`backup.zip`、`source.zip`；
  - 题面出现"源码/仓库/流水线/CI/CD/制品库/部署"。

- **判据（先拿源码，再找凭据）**
  1. **源码泄露**：
     - `.git/HEAD` 可访问 → `git-dumper <url>/.git/ out` 或手工 `wget` 对象；
     - `.svn/wc.db`、`.hg/`、`backup.zip`、`www.zip`、`Dockerfile`、`.env`、`docker-compose.yml`。
  2. 源码里搜密钥：`grep -rniE "password|secret|token|api[_-]?key|BEGIN .*PRIVATE KEY" .`；
     重点 `config/`、`.env`、`ci/`、`Jenkinsfile`、`.gitlab-ci.yml`、`deploy/`。
  3. **CI/CD 界面**：
     - Jenkins：匿名可读 → `/script`（Groovy RCE）或 `/manage` 凭据泄漏；
     - GitLab：注册开 → 项目可见 → CI 变量/runner token；`/api/v4/projects` 枚举；
     - Gitea：`/api/v1/repos/search`；默认管理员弱口令；
     - 制品库（Nexus/Harbor）：匿名拉镜像 → 镜像层里找密钥。
  4. **凭据复用**：仓库里的 SSH key/云 AK/数据库口令 → 试下一跳（部署机、K8s、数据库）。

- **命令**
  - `git-dumper http://t/.git/ out`（若无该工具：`wget -r -np http://t/.git/`）
  - `curl -s http://t/.git/config`、`curl -s http://t/.git/HEAD`
  - Jenkins：`curl -s http://t:8080/script`（POST Groovy 前先确认未授权）
  - GitLab：`curl -s "http://t/api/v4/projects?per_page=100"`
  - 镜像：`docker pull t/repo:tag`（镜像里已装 docker CLI）→ `docker save | tar -x` 挖层

- **坑**
  - `.git` 常被 403，但 `/.git/HEAD`、`/objects/` 可能仍可读；
  - 拿到源码先看 `README`/`docker-compose`，部署方式决定下一跳；
  - CI 变量里常直接躺着目标机器的 ssh key。
