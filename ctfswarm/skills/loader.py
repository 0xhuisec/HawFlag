"""技能加载：按需读取 <目录>/<题型>/SKILL.md（agentskills 风格的 markdown 指南）。

对标 ARTEX/Claude 的 Skills：frontmatter(name/description) + markdown 正文。
solver 只在确定题型后把对应 skill 正文注入上下文，prompt 小、更快更省。

查找顺序：传入的目录（多个用 os.pathsep 分隔，如页面编辑保存的覆盖目录、用户自定义目录）→ 内置目录。
按文件修改时间缓存：在页面上改了指南，下一次开打就会用上，不用重启。
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from ..paths import BUILTIN_SKILLS_DIR


@dataclass
class Skill:
    name: str
    description: str
    body: str
    path: str = ""


def _parse_frontmatter(text: str) -> tuple[dict, str]:
    meta: dict = {}
    body = text
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            fm = text[3:end].strip()
            body = text[end + 4:].lstrip("\n")
            for line in fm.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
    return meta, body


def valid_category(category: str) -> bool:
    """题型名只能是简单目录名，防止 ../ 之类的路径穿越。"""
    return bool(category) and category not in (".", "..") and not any(c in category for c in "/\\:") \
        and not category.startswith(".")


class SkillLoader:
    def __init__(self, skill_dir: "str | list | tuple | None" = None):
        raw = list(skill_dir) if isinstance(skill_dir, (list, tuple)) else str(skill_dir or "").split(os.pathsep)
        dirs: list = []
        for d in raw:
            d = (d or "").strip()
            if d and d not in dirs:
                dirs.append(d)
        if BUILTIN_SKILLS_DIR not in dirs:
            dirs.append(BUILTIN_SKILLS_DIR)
        self.dirs = dirs
        self._cache: dict = {}     # path -> (mtime, Skill)

    def path_for(self, category: str) -> Optional[str]:
        if not valid_category(category):
            return None
        for d in self.dirs:
            p = os.path.join(d, category, "SKILL.md")
            if os.path.isfile(p):
                return p
        return None

    def load(self, category: str) -> Optional[Skill]:
        path = self.path_for(category)
        if not path:
            return None
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return None
        hit = self._cache.get(path)
        if hit and hit[0] == mtime:
            return hit[1]
        try:
            # utf-8-sig：记事本存的带 BOM 的文件也能读；个别坏字节用替换符，不让一份指南文件拖垮整类题
            with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                text = f.read()
        except OSError:
            return None
        meta, body = _parse_frontmatter(text)
        skill = Skill(name=meta.get("name", category), description=meta.get("description", ""),
                      body=body, path=path)
        self._cache[path] = (mtime, skill)
        return skill
