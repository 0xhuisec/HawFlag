"""包内资源路径：前端页面与内置题型指南都随 Python 包一起安装（非 editable 安装也能找到）。"""
from __future__ import annotations

import os

PKG_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(PKG_DIR, "web")
BUILTIN_SKILLS_DIR = os.path.join(PKG_DIR, "skills", "builtin")
