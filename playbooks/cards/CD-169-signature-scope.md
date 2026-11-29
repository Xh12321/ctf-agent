# CD-169 签名密钥来自手头材料 + 授权串作用域复用
- **触发条件**
  - 回调/开放接口带 `sign`/`signature`/`authorization`，服务端用对称方式校验；
  - 手头有公开材料（证书、公钥、README、静态文件、客户端常量）；
  - 同一串授权/签名换个路径、换个方法仍然被接受。
- **判据**
  1. **兼容分支最爱拿公开材料当密钥**：MD5/SHA1 兼容通道的 key 常直接取证书 Base64 正文、
     PEM 去头去换行、文件原文——"公钥当 HMAC key"是历史包袱，不是笔误。
  2. 签名覆盖范围要分开验：Host / path / method / query / body 各自是否参与；
     只签 Host 的授权串可复用到全站。
  3. 复算必须逐字段对齐：键排序、URL 编码、大小写、空值、JSON 分隔符，错一个全错。
- **命令**
  - `tools/sigaudit.py mac --params 'amount=1&order=2&status=SUCCESS' --sign <hex|b64> --material cert=./public.pem --material readme=./README.md`
  - 命中后 `--forge 'amount=0&...'` 直接签新参数
  - `tools/sigaudit.py scope --url-template 'https://h/api?id=1&sig={S}' --sign '<S>' --paths '/,/bucket/v1/' --enumerate`
- **坑**
  - 签的是 body 不是 query（`--params` 换请求体原文）；
  - timestamp/nonce 参与签名时也要放进 `--params`；
  - 作用域测试要拿**受保护路径**当 `--paths`，`/` 永远 200。
- **预算**：材料 ≤ 6 种编码、canonical ≤ 8 种；一次不中先补材料，不要盲猜算法。
