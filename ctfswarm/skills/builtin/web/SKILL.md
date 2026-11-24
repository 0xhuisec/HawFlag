---
name: web-ctf
description: Web 题通用解法——侦察、常见漏洞类、工具链
---

# Web CTF 解题指南

## 开场侦察
- `curl -sS -i <url>` 看响应头/cookie/框架指纹；`curl -sS <url>/robots.txt`。
- 看页面源码、JS：`curl -sS <url> | grep -iE 'api|token|flag|admin|debug'`。
- 目录/参数爆破（装了的话）：`ffuf -u <url>/FUZZ -w <wordlist>`、`gobuster dir`。
- 注意 HTTP 头里的框架版本、`Set-Cookie` 的结构（JWT? session?）。

## 常见漏洞类与切入点
- **SQL 注入**：`'`、`" or 1=1-- -`、报错/布尔/时间盲注；可写 python requests 脚本自动化。考虑用 sqlmap。
- **SSTI**（模板注入）：输入 `{{7*7}}` / `${7*7}` / `<%= 7*7 %>` 看是否被求值 → RCE。
- **文件包含/读取**：`?file=../../../../etc/passwd`、`php://filter/convert.base64-encode/resource=index.php` 读源码。
- **命令注入**：`;id`、`|id`、`$(id)`、反引号。
- **反序列化**：PHP `O:` 串、Python pickle、Java；看有无 `unserialize`。
- **JWT**：弱密钥爆破（`jwt_tool`/hashcat），`alg:none`，kid 注入。
- **SSRF**：让服务去访问内网/元数据 `http://169.254.169.254/`。
- **XXE**：可控 XML → 读文件/SSRF。
- **逻辑漏洞/越权**：改 id、改价格、竞态。

## 工具与技巧
- 写 `solve.py`（requests/httpx）自动化多步交互，比手打 curl 快。
- 需要浏览器渲染/JS 的用 playwright。
- flag 常在：`/flag`、环境变量、数据库某表、源码注释、admin 页面、HTTP 响应。
- 找到可复用的 cookie/凭据/内网地址 → `record_fact scope=global`。

## 专用工具（本框架内置）
- `http_request(method, url, headers, body, follow)`：发一次请求，返回状态 / 响应头 / 截断正文，
  并自动记入本题 `http_history`（有沙箱 target 网络模式时只能连题目目标）。
- `http_history(filter, limit)`：回看发过哪些请求、各自的状态码。
- 多步链路（登录→带 cookie→越权）还是写 `solve.py` 更顺手；确认的注入点 / 端点 / 凭据用 `remember`
  （kind=vuln/endpoint/credential）记下。
