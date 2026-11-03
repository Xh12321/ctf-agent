# CD-106 静态提取优先于"把二进制跑起来"

- **触发指纹**：`strace ./chal` 里**没有任何 write 调用**，程序不输出、直接挂住。
- **30 秒判决**：`strace -f -e trace=write,read ./chal`（无 write → 别指望交互）；
  同时 `strings -n 6 ./chal | grep -i flag`。
- **破局动作**：立刻切静态：`objdump -d` / `capstone` 反汇编主函数，
  或 `gdb -batch -ex 'b exit' -ex run -ex 'x/s $rdi'` 抓收尾状态。
  g-14 的 flag 就在数据段，静态一次出；gdb 追死循环浪费了整段上下文。
- **反例/坑**：不是所有"不输出"的题都能静态出（有的要算），但**先花 2 分钟静态**永远是正收益。
- **出处**：g-14、g-21（g-21 明确"勿运行二进制"，26 步序列靠读源码）。
