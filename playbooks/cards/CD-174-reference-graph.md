# CD-174 资源引用图遍历与能力引用越权
- **触发条件**
  - JSON 资源带 `parent_ref`/`parent`/`directoryId`/`ref`/`owner_ref`，值可能是 id 或 URL；
  - 有 `resolve`/`lookup`/`expand*` 接口，给引用就返回完整对象；
  - 列表只回 id/名称，但详情对"别人的 id"也给全量。
- **判据**
  - **授权不一致**比猜 id 值钱：同一对象经两个入口（get vs lookup、detail vs export）
    结果不同时取宽松的那个；get 403 不代表对象不可读。
  - **引用即能力**：`expand=directory/members/owner` 常绕过归属检查，把 root/admin 带出来。
  - 敏感字段优先：token/credential/secret/bootstrap/ops*/apiKey，哪怕嵌套 3 层也要记录。
- **命令**
  - `tools/webprobe/refwalk.py walk --url 'http://h/api/node?id={ID}' --start 1`
  - `tools/webprobe/refwalk.py expand --url 'http://h/api/node?id=1&expand={V}'`
  - `tools/webprobe/refwalk.py lookup --url 'http://h/api/lookup?id={ID}' --own-id 1 --ids 2,3,4`
- **坑**
  - 引用字段名要看原始 JSON（`*_ref`/`*Id` 两种风格）；
  - 引用是 URL 时只走同源，别打到外网；
  - 遍历要有深度/节点上限，避免环形图。
- **预算**：≤ 40 节点；无敏感字段先 expand 再换入口。
