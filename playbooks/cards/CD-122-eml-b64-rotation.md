# CD-122 钓鱼邮件 .eml：先剥 MIME，再看"不像正常编码"的部分

- **触发指纹**：`.eml` 里有多个 part、base64 正文、以及一段看起来像 base64 但不是的字符串
  （比如带 `#U2122` 这类 HTML 实体）。
- **30 秒判决**：`python3 -c` 用 `email` 模块把所有 part 解出来；先 `grep -i 'flag\|HTB'`。
- **破局动作**：flag 常**直接以 base64 或凯撒/ROT 形式**躺在正文或 header 里；
  逐个 part 试 `base64 -d`、`rot13`、反转、去掉分隔符再 b64。
- **反例/坑**：`.eml` 里的 HTML 实体（`#U2122`）会干扰肉眼，先 `html.unescape`。
- **出处**：通用技术沉淀（已脱敏，判据与命令均可复现）
