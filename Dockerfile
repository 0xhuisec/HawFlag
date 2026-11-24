# HawFlag 一键部署镜像：Web 控制台 + 常用 CTF 分析工具。
# 同一个镜像也可以当"命令沙箱"镜像用（配置 → 命令沙箱 → 镜像填 hawflag:latest）。
#   构建：docker build -t hawflag .
#   运行：docker compose up -d    然后打开 http://127.0.0.1:8899
#   首次打开要设置管理员密码，页面要的初始化码用 docker compose logs hawflag 查看
#   （或在 docker-compose.yml 里用 HAWFLAG_ADMIN_USER / HAWFLAG_ADMIN_PASSWORD 预先指定管理员）
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash ca-certificates curl wget git file xxd binutils gdb strace ltrace procps \
        netcat-openbsd socat iptables openssl \
        unzip p7zip-full zstd sqlite3 jq binwalk libimage-exiftool-perl zbar-tools \
        build-essential libgmp-dev \
        nmap sqlmap tshark steghide foremost pngcheck patchelf upx-ucl john poppler-utils \
    && rm -rf /var/lib/apt/lists/*

# pwntools/pycryptodome/gmpy2/z3：解题常用；ROPgadget+capstone：rop_gadgets/disasm 专用工具；sympy：factor/rsa_attack 分解；
# pillow/numpy/scapy/bs4/pyjwt/lxml：图片隐写、流量、网页题常用。
# 这些是"工具库"页面里标着「基础」的工具；其余的（angr、ffuf、zsteg、volatility3…）在「工具库」页面按需安装。
RUN pip install pwntools pycryptodome gmpy2 z3-solver requests ROPgadget capstone sympy \
        pillow numpy scapy beautifulsoup4 pyjwt lxml

# 可选：装上外部 agent 的命令行（Claude Code / Codex），用于"外部 agent"模型在容器里跑（控制台 Docker 部署、
# 或外部 agent 勾选"在命令沙箱容器里运行"时）。默认不装（Node.js 体积较大）：
#   docker build --build-arg INSTALL_AGENTS=1 -t hawflag .
#   （docker compose：在 docker-compose.yml 的 build 下加 args: { INSTALL_AGENTS: "1" }）
# 容器里没有你本机的登录状态：外部 agent 模型要在页面上填 API Key。
ARG INSTALL_AGENTS=0
RUN if [ "$INSTALL_AGENTS" = "1" ]; then \
        curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
        && apt-get install -y --no-install-recommends nodejs \
        && npm install -g @anthropic-ai/claude-code @openai/codex \
        && npm cache clean --force && rm -rf /var/lib/apt/lists/*; \
    fi

# 非 root 用户：沙箱的 target 网络模式用它执行命令（改不了容器里的防火墙规则）
RUN useradd -m -u 1000 -s /bin/bash ctf

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY hawflag ./hawflag
RUN pip install .

VOLUME ["/data"]
EXPOSE 8899
# /api/auth/me 不用登录也能访问：用它判断控制台是否在正常响应
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8899/api/auth/me >/dev/null || exit 1
# 容器里监听 0.0.0.0，由 compose 只发布到本机 127.0.0.1；通过 localhost 访问时不需要 --allow-host
CMD ["hawflag", "serve", "--host", "0.0.0.0", "--port", "8899", "--data", "/data"]
