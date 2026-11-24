---
name: pwn-ctf
description: 二进制利用——栈/堆漏洞、pwntools 流程
---

# Pwn CTF 解题指南

## 开场
- `file`、`checksec`（看 RELRO/Canary/NX/PIE）。这决定利用手法。
- `strings`、`objdump -d`、r2/ghidra 找危险函数：`gets/read/strcpy/printf/system`。
- 本地有 libc 就记下版本；远程题常给 libc 文件。

## 常见漏洞 → 手法
- **栈溢出**：无 canary → 覆盖返回地址。NX 开 → ROP；有 `system`/`/bin/sh` → ret2libc。
- **格式化字符串**：`%p`/`%n` 泄露/任意写（改 GOT、返回地址）。
- **堆**：UAF、double free、tcache poisoning、fastbin attack（按 glibc 版本选手法）。
- **整数/off-by-one**、栈迁移、ret2csu、ret2dlresolve。

## pwntools 模板
```python
from pwn import *
context.binary = e = ELF('./bin')
libc = ELF('./libc.so.6')  # 若有
io = remote('host', port) if args.REMOTE else process('./bin')
# ... 构造 payload ...
io.sendline(payload)
io.interactive()
```
- 泄露 libc 地址 → 算 base → 调 `system("/bin/sh")` 或 one_gadget。
- `cyclic`/`cyclic_find` 定位溢出偏移；`ROP(e)` 自动找 gadget。
- 本地打通再 `args.REMOTE` 切远程。拿到 shell 后 `cat flag`。

## 注意
- 远程交互时机/缓冲很关键，用 `recvuntil` 对齐。
- 泄露地址注意是否 PIE，base 对齐。

## 专用工具（本框架内置，优先用）
- `checksec(path)`、`elf_info(path)`：不执行二进制就看保护机制、架构、入口、PLT/GOT、危险函数。
- `cyclic(length)` 生成偏移序列，溢出后把覆盖到 EIP/RSP 的 4/8 字节喂给 `cyclic_find(value)` 定位偏移。
- `rop_gadgets(path, query)`：按关键字（如 `pop rdi`、`syscall`）搜 gadget。
- `gdb_batch(path, commands, stdin)`：批量跑 gdb 命令调试（受沙箱约束）。
- `disasm(path, symbol_or_addr)`：反汇编某函数 / 地址附近。
- 确认了偏移 / 泄露地址 / libc base / one_gadget 立刻 `remember`（kind=offset/address/leak）。
