---
name: crypto-ctf
description: 密码学题——识别体制、经典攻击、z3/sage 工具链
---

# Crypto CTF 解题指南

## 先识别
- 读题给的脚本/密文，判断是什么体制：RSA / AES / ECC / 古典 / 哈希 / 自定义。
- 看给了哪些参数（n,e,c? 多组? nonce 复用?），这决定攻击面。

## RSA 常见攻击
- e 小（e=3）且无填充：直接开 e 次方根。
- n 可分解：`factordb`、小因子、Fermat（p,q 接近）、Pollard rho。
- 共模攻击（same n 不同 e）、Wiener（d 小）、Hastad 广播。
- 用 `python` + `pycryptodome` / `gmpy2`；复杂的用 sagemath。

## 对称/其他
- AES-ECB：分组可控 → 字节级泄露（ECB cut-and-paste / byte-at-a-time）。
- CBC：翻转攻击、padding oracle。
- nonce/IV 复用（CTR、流密码、ECDSA 同 k）→ 恢复密钥。
- 古典密码：凯撒/维吉尼亚/替换，`quipqiup`、词频分析。
- 哈希：长度扩展（hashpump）、碰撞、彩虹表。

## 工具
- `python3 -c` 快速算；`sage` 解方程/格；`z3` 解约束。
- 写 `solve.py` 把攻击落地，别只在脑子里推。
- 格攻击（LLL）：sage 的 `Matrix(...).LLL()`。

## 专用工具（本框架内置，优先用）
- `crypto_identify(text)`：识别 hex/base64/base32/JWT/摩斯/大整数 等格式。
- `rsa_attack(n, e, c, extra)`：自动试低指数开根、Fermat（p≈q）、Wiener（d 小）、共模（extra 带 e2/c2）、
  已知因子（extra 带 p 或 q）、小因子/Pollard。参数可用十进制或 `0x` 字符串。
- `factor(n, budget)`：分解整数（试除 + Pollard rho，sympy 可用时用它）。
- 复杂情形（多素数、OAEP、LSB oracle、格）仍要写 `solve.py`。
- 分解出的因子 / 还原的中间值用 `remember`（kind=key/intermediate）记下。
