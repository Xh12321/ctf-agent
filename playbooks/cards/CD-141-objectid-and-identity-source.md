# CD-141 对象 ID / 身份来源：三种响应语义 + 副作用在别处

- **触发条件（只看形状）**
  - URL 或表单里出现"像 ID 的数字"（`/order/300123/receipt`、`user_id=10032`、隐藏字段）；
  - 响应里出现 `401/403`、`200 但空壳`、或"归档/删除/审批"这类**动作**链接。
- **三种语义必须先分清（判错就会把目标当不存在）**
  | 响应 | 语义 | 备注 |
  |---|---|---|
  | 200 + 自己那份内容 | MINE | 基线 |
  | 404 / 200 空壳 | 不存在 | 基线 |
  | **401 / 403** | **存在但不属于我** | 这就是越权目标，不是"没有" |
  | 200 但正文不同 | 可能读到了别人的 | 候选，需 diff 定性 |
- **动作类接口的坑：后果不在响应里**
  - `/{id}/archive` 可能回空 200，真实变化体现在**列表页少一条**；
  - 基线必须在**动作之前**取；若分类用的就是动作 URL，扫描本身就会改状态，
    必须分离"只读分类端点"与"动作端点"，否则归属全错。
- **身份可能来自请求头（拼写是主要门槛）**
  - 同一身份头可能叫 `X-UserId` / `X-User-Id` / `X-USER-ID` / `X_Uid`；
  - 先做"全变体 × 少量值"重放，任何差异都报；生效后再按语义 sweep（整数 uid / 用户名字典）。
  - sweep 聚类必须做**数字归一化**：错误回显带 id 时，否则每条都是"新身份"。
- **命令**：
  - `python3 tools/webprobe/objid_fuzz.py probe --url 'http://h/order/{id}/receipt' --known <我的ID> --span 900`
  - `python3 tools/webprobe/objid_fuzz.py probe --url 'http://h/order/{id}/archive' --probe-url 'http://h/order/{id}/receipt' --action --observe 'http://h/list'`
  - `python3 tools/webprobe/header_identity.py probe --url <U>` → `sweep --header <生效头> --start 1 --end 120000`
- **预算**：±span 900 约 1-2 分钟；全空间用 `grid --step 997` 粗扫再细扫，别一上来百万级顺序扫。
