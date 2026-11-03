# CD-123 加壳二进制：先判壳，UPX 现场脱，别手拆

- **触发指纹**：`file` 报 `no section header` / 静态链接但只有 8 KB；`strings` 空。
- **30 秒判决**：`upx -d packed -o out` 直接试；失败再 `binwalk -eM`。
- **破局动作**：脱壳后 `strings -n 6 out | grep -i flag`；没有就 `objdump -d` 看主逻辑。
- **反例/坑**：g-12 的壳去掉后是**未 strip 的 PIE**，直接 `nm`+`strings` 就够；
  真正的坑是"以为要手写 unpacker"——先花 10 秒试 UPX。
- **出处**：g-12（200，0.3 min）、g-32（100，1.8 min）。
