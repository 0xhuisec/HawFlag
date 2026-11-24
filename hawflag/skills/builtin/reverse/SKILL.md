---
name: reverse-ctf
description: 逆向题——静态/动态分析、符号执行
---

# Reverse CTF 解题指南

## 先看文件
- `file <bin>`、`strings -n 6 <bin> | grep -iE 'flag|pass|key|wrong|correct'`。
- `checksec <bin>`（如装了）；看架构、是否加壳（`upx -d` 脱壳）。

## 静态分析
- 快速看符号/反汇编：`objdump -d`、`nm`、`radare2`（`r2 -A`，`aaa; pdf @ main`）。
- 有 ghidra/IDA 更好；无 GUI 时用 r2 的反编译插件或 `retdec`。
- 关注：比较 flag 的逻辑、xor/位运算变换、check 函数。

## 动态分析
- `ltrace`/`strace` 看库调用/系统调用。
- `gdb`（gef/pwndbg）下断在比较处，dump 寄存器/内存。
- 直接跑：`echo <guess> | ./bin`。

## 符号执行（强力）
- `angr`：对"输入→通过校验"类题很有效。写脚本让 angr 找到到达 success 分支、避开 fail 分支的输入。
  ```python
  import angr, claripy
  p = angr.Project('./bin', auto_load_libs=False)
  sm = p.factory.simulation_manager(p.factory.entry_state())
  sm.explore(find=<success_addr>, avoid=<fail_addr>)
  print(sm.found[0].posix.dumps(0))
  ```
- 约束求解也可用 z3 手工建模。

## 技巧
- flag 往往由算法从常量生成；把变换逆过来即可，不必跑原程序。
- 写 `solve.py` 复现变换。

## 专用工具（本框架内置）
- `elf_info(path)`：架构、入口、段、危险 / 可疑符号（win/backdoor 等）一眼看清。
- `disasm(path, symbol_or_addr, count)`：反汇编某函数 / 地址附近（优先 capstone，进程内，不执行二进制）。
- `strings_grep(path, pattern, min_len)`：抽可打印字符串并按正则过滤，找 flag 格式 / 关键常量。
- `carve(path)`：扫内嵌文件签名，发现附加数据。
- 还原出的算法 / 关键常量 / 中间值用 `remember`（kind=intermediate/constraint）记下。
