# CD-116 静态博客的 flag 藏在"分块缓存"里：chunked 是不被缓存的分界

- **触发指纹**：自研缓存层（cache key = 方法+路径+若干 header），flag 在 `/admin/flag`；
  你已确认缓存把所有请求当成同一 key（分块传参无效）。
- **30 秒判决**：找一个**位于 cache-key 之外**的请求特征。候选：
  `Transfer-Encoding: chunked`、重复 header、`Connection`、headers 顺序、HTTP/2 伪头。
- **破局动作**（g-03 链）：
  1. 确认缓存不放行 chunked → 但它可能**同时**不缓存"与已知 key 相同但 TE 不同的请求"；
  2. 探测"缓存已存 key"的判定是否只比 path+query → 用能进 admin 的**代理侧**请求
     （如 `X-Forwarded-Host` / 内部 JWKS 端点）先让缓存存下一份 admin 可见的响应；
  3. 访问同 key 拿缓存副本。
- **反例/坑**：投毒有 **60 秒 TTL 窗口**（g-03），必须"投毒→立刻取"一气呵成，
  别在中间跑别的探测。
- **出处**：g-03（700，9.5 min）。
