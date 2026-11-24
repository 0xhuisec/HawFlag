---
name: car-ctf
description: 车联网/IoT——CAN 总线、固件、车载协议
---

# 车联网 / IoT CTF 解题指南

## CAN 总线
- 数据常以 candump 日志给出：`(timestamp) interface ID#DATA`。
- 工具：`can-utils`（`candump`/`cansend`/`cangen`），虚拟总线 `vcan0`：
  ```
  sudo modprobe vcan; sudo ip link add dev vcan0 type vcan; sudo ip link set up vcan0
  canplayer -I dump.log vcan0        # 重放
  candump vcan0 | sort | uniq -c     # 找高频/异常 ID
  ```
- 思路：找特定 CAN ID 的 payload 变化对应某动作（开锁/仪表）；diff 两段日志找触发帧。
- UDS 诊断（ISO 14229）：`0x22` 读数据、`0x27` SecurityAccess（seed-key 算法常是题眼）、`0x2E` 写。
- ISO-TP 多帧重组：`isotprecv`/`isotpsend`。

## 固件 / 嵌入式
- `binwalk -e firmware.bin` 解包文件系统，找 `/etc/passwd`、硬编码密钥、后门。
- 提取后 `grep -rniE 'flag|passwd|key|secret'`。
- 架构多为 ARM/MIPS，逆向参考 reverse skill；可用 qemu-user 跑单个二进制。

## 车载协议/其他
- MQTT、蓝牙、OBD-II PID、TPMS、遥控钥匙(RF, 用 `rtl_433`/`universal radio hacker`)。
- 日志里找 seed-key 配对、重放窗口、弱校验。

## 技巧
- 数据量大先统计：按 CAN ID 分组、找计数器/校验字节规律。
- 把解码逻辑写成 `solve.py` 复现。
- 找到的密钥/算法 → record_fact（可能跨题复用）。
