> 来源: skills/pentest-kit/references/version-cve-reflex.md（2026-11-17 迁入 deskb 知识通道）
> 检索: `deskb.py doc 版本指纹到CVE`

# 版本指纹 → CVE/PoC 强制检索(实战沉淀)

## 触发器(任一命中即检索,不可跳过)
- 任何「产品名 + 版本号」到手:响应头(Server/X-Powered-By)、登录页 footer、/metrics、package.json、JS bundle 文件名、whatweb、nmap -sV、307 跳转链、落地页版权行
- 组件组合指纹(前端框架 + 运行时 + 后端框架):如 Next.js + React 版本对、Dify + Next.js、管理面板 + 插件版本

## 危险信号词(= 未打补丁窗口,优先级拉满)
canary / preview / rc / beta / alpha / nightly / -dev / 日期后缀 / 0.x 早期大版本 / EOL 分支 / **补丁版差一**(目标 15.5.6 而 advisory 修于 15.5.7)

## 动作序列(强制,按序)
0. **本地库先行**:`python3 <REPO>/tools/kbfind.py --any <产品名,框架名,机制词>`——命中 references/pocs/SKILL 任意行即读全文。前一轮复盘沉淀的案例+现成 PoC 脚本就是为此存在;跳过这步直接 web 是实战翻车根因(案例见下)。
1. WebSearch:「<产品> <版本> CVE」「<产品> <版本> advisory」「<CVE id> PoC github」——**至少换 2~3 个关键词族**(产品名 / 底层组件名 / 漏洞机制名):同一漏洞常挂在组件侧(如 Next.js 的 RCE 实为 React Flight 的 CVE,别名 CVE-2025-66478/GHSA-9qr9-h5gf-34mp,NVD 还 rejected 过一次),单一词族检索失败≠无洞。
2. 官方 advisory 确认影响区间;canary 版不在 semver 区间内时按 commit 时间窗判断
3. GitHub 找**现成 exploit 脚本**(整脚本 > payload 片段;看回显通道:响应体 / 响应头 / redirect digest / OOB)
4. 本地顺手:`nuclei -u <url> -silent -nc -t <模板目录>`、`/usr/bin/searchsploit <产品>`
5. **打前先看 writeup 的取输出方案**:PoC 请求格式只解决"能不能打",无回显漏洞还要搜「CVE-xxxx writeup / OOB / 输出回显」拿到外带通道(教训:只看请求格式,盲试 3 参形式+猜 www 路径烧 5 轮;检索一步可得)。细则:`read references/blind-rce-exfil.md`
6. 公开 PoC 直接适配改造(换 target / 命令 / 回显),不要重造轮子

## 实测案例
- **案例**:Dify 1.9.2 → Next.js 15.5.6 + React 19.2.0-**canary** = 未打补丁窗口 → CVE-2025-55182(React2Shell)。freeqaz/react2shell 的 `exploit-redirect.sh` 拿来即用:POST 任意真实路由(如 /signin)+ `Next-Action: x` + `$@0` 假 Chunk + `_prefix` 注 execSync + NEXT_REDIRECT digest 回显 `x-action-redirect` 头。教训:指纹早已采到,缺的只是「版本号喂给检索」这最后一步。
- **案例(能力在库未检索的对照实测)**:对一个 Dify 1.9.2 形态的目标,本文件与 `pocs/react2shell_rce.py` 早已在库——但解题时只走了 web 检索(关键词偏「Next.js image optimization」,命中的全是别的 CVE),本地库一步没查,把「API 断链」误判为部署损坏,在端口/网段/重启上零收益烧 2 小时。**两条根因:①本地 KB 检索不是机械动作(已修:kbfind.py+速查表+本步骤 0);②版本号读的是 package.json 范围值(react 19.1.1),真实运行时是 19.2.0-canary,危险信号词根本没被触发(已修:锁文件/chunk 取精确值)**。
- **案例**:ComfyUI 0.9.2 + Manager 3.37.1 → CVE-2025-67303(userdata 路径校验绕过)。公开 CVE 描述即给出 %2F 思路。

## 纪律
- 版本号没喂过检索,不许在报告/复盘里写「无已知漏洞」。
- 反序列化/RCE 类 CVE 的公开 PoC 通常就是 bash/python 现成脚本——检索成本 1 轮,收益整题。
- 配套 PoC 已入库:`skills/pentest-kit/pocs/react2shell_rce.py`(requests 版,直接改 TARGET/CMD)。
