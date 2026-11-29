# CD-173 前端 dev server / sourcemap 源码收割
- **触发条件**
  - 响应头/页面出现 `vite`、`/@vite/client`、`_next/static/`；
  - `/src/*.tsx`、`/@fs/*` 能 200；
  - JS 结尾有 `//# sourceMappingURL=`，map 里带 `sourcesContent`。
- **判据**
  - dev server 的模块图**可枚举**：从入口按 import 递归；`router` 里 import 了但没注册的
    组件仍能被直接 GET（"未注册 ≠ 不可访问"）。
  - sourcemap 的 `sourcesContent` == 源码，比反混淆快一个数量级：密钥/内部域名/被注释接口全在。
  - 秘密扫描按"高价值可验证"排序：API base/内部 host/密钥 → 注释 → TODO。
- **命令**
  - `tools/webprobe/srcmap.py vite --url http://h:5173 --out src`
  - `tools/webprobe/srcmap.py routes --url http://h:5173 --try`
  - `tools/webprobe/srcmap.py next --url http://h:3000`
  - 拿到 JS 密钥/常量后接 `tools/jseval.py sweep` 还原
- **坑**
  - 入口 script 可能没引号（`src=/src/main.tsx`），解析要兼容；
  - import 常省略扩展名，逐个补 `.tsx/.ts/.js` 试；
  - 源码里"未注册路由"要真的 GET 一次才算可访问。
- **预算**：模块 ≤ 200 个；一轮 no hit 就转找 `.map` 或换 chunk。
