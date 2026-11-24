---
name: misc-ctf
description: 杂项/取证/隐写——文件分析、编码、流量
---

# Misc / Forensics CTF 解题指南

## 万能第一步
- `file <f>`、`binwalk <f>`（找内嵌文件）、`strings -n 6 <f> | grep -i flag`。
- `xxd <f> | head`、`exiftool <f>`（元数据）。
- 不认识的编码：base64/base32/hex/ROT/摩斯/二维码。`echo ... | base64 -d`。

## 隐写
- 图片：`zsteg`(png/bmp)、`steghide extract`(jpg，可能要密码)、LSB、通道分离（`stegsolve`/PIL）。
- 音频：看频谱图（`sox`/Audacity），DTMF，慢扫描电视(SSTV)。
- 文件尾部/多文件拼接：`binwalk -e`、手动按 magic 切。

## 取证
- 磁盘/内存：`volatility`（内存取证，找进程/命令/文件）。
- 流量 pcap：`tshark -r f.pcap`、follow TCP stream、导出对象(`--export-objects`)、找 HTTP/FTP 明文凭据、USB 键盘流量还原。
- 压缩包：爆破 `fcrackzip`/`john`，已知明文攻击(`bkcrack`)。

## 编码/杂
- 多层编码就一层层剥。
- `CyberChef` 思路：magic 自动识别。
- 常见 flag 藏法：元数据、末尾、隐藏分区、颜色通道、文件名、时间戳。

## 专用工具（本框架内置）
- `carve(path)`：扫文件里内嵌的 zip/png/elf/pdf… 签名（offset），找附加 / 隐藏数据。
- `stego_scan(path)`：图片隐写快查——IEND/EOI 之后的附加数据、内嵌压缩包、exiftool 元数据，并给后续建议。
- `strings_grep(path, pattern)`、`crypto_identify(text)`、`factor(n)` 也常用。
- 更深的隐写用 `run_shell` 跑 `zsteg -a` / `steghide extract` / `binwalk -e` / `foremost`。
- 找到的 flag 片段 / 中间线索用 `remember`（kind=flag_part/intermediate）记下。
