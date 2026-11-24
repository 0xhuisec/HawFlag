"""多比赛工作区：每场比赛一个独立的数据目录（数据库 + 工作目录 + 附件），互不干扰。

目录布局（向后兼容）：
  <数据目录>/ctfswarm.db, runs/          ← 默认工作区 "default"（升级前的数据就在这里）
  <数据目录>/workspaces/<id>/ctfswarm.db, runs/, meta.json   ← 其它比赛
  <数据目录>/workspace.json             ← 当前选中的工作区
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time

DEFAULT_ID = "default"
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")


class Workspaces:
    def __init__(self, data_dir: str):
        self.root = os.path.abspath(data_dir)
        os.makedirs(os.path.join(self.root, "workspaces"), exist_ok=True)

    # ---- 路径 ----
    def path(self, wid: str) -> str:
        if wid == DEFAULT_ID:
            return self.root
        if not _ID_RE.match(wid or ""):
            raise ValueError(f"非法的工作区 id: {wid!r}")
        return os.path.join(self.root, "workspaces", wid)

    def db_path(self, wid: str) -> str:
        return os.path.join(self.path(wid), "ctfswarm.db")

    def workdir(self, wid: str) -> str:
        return os.path.join(self.path(wid), "runs")

    def exists(self, wid: str) -> bool:
        try:
            return wid == DEFAULT_ID or os.path.isfile(os.path.join(self.path(wid), "meta.json"))
        except ValueError:
            return False

    # ---- 元数据 ----
    def _meta(self, wid: str) -> dict:
        if wid == DEFAULT_ID:
            p = os.path.join(self.root, "workspace.json")
            name = "默认比赛"
            try:
                with open(p, encoding="utf-8") as f:
                    name = json.load(f).get("default_name") or name
            except (OSError, ValueError):
                pass
            return {"id": DEFAULT_ID, "name": name, "created_at": 0}
        with open(os.path.join(self.path(wid), "meta.json"), encoding="utf-8") as f:
            d = json.load(f)
        d["id"] = wid
        return d

    def list(self) -> list:
        out = [self._meta(DEFAULT_ID)]
        base = os.path.join(self.root, "workspaces")
        for wid in sorted(os.listdir(base)):
            if self.exists(wid):
                try:
                    out.append(self._meta(wid))
                except (OSError, ValueError):
                    continue
        active = self.active
        for d in out:
            d["active"] = d["id"] == active
        return out

    # ---- 当前工作区 ----
    def _state(self) -> dict:
        try:
            with open(os.path.join(self.root, "workspace.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_state(self, st: dict) -> None:
        p = os.path.join(self.root, "workspace.json")
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False)
        os.replace(tmp, p)

    @property
    def active(self) -> str:
        wid = self._state().get("active") or DEFAULT_ID
        return wid if self.exists(wid) else DEFAULT_ID

    def set_active(self, wid: str) -> None:
        if not self.exists(wid):
            raise KeyError(wid)
        st = self._state()
        st["active"] = wid
        self._save_state(st)

    # ---- 增删改 ----
    def _new_id(self, name: str) -> str:
        slug = re.sub(r"[^a-z0-9_-]+", "-", (name or "").lower()).strip("-_")[:40]
        if not slug or not _ID_RE.match(slug) or slug == DEFAULT_ID:
            slug = "ws"
        wid, i = slug, 2
        while self.exists(wid) or os.path.exists(os.path.join(self.root, "workspaces", wid)):
            wid = f"{slug}-{i}"
            i += 1
        return wid

    def create(self, name: str) -> str:
        name = (name or "").strip() or "新比赛"
        wid = self._new_id(name)
        p = self.path(wid)
        os.makedirs(os.path.join(p, "runs"), exist_ok=True)
        with open(os.path.join(p, "meta.json"), "w", encoding="utf-8") as f:
            json.dump({"name": name[:80], "created_at": time.time()}, f, ensure_ascii=False)
        return wid

    def rename(self, wid: str, name: str) -> None:
        name = (name or "").strip()[:80]
        if not name:
            raise ValueError("名称不能为空")
        if wid == DEFAULT_ID:
            st = self._state()
            st["default_name"] = name
            self._save_state(st)
            return
        meta = self._meta(wid)
        meta["name"] = name
        meta.pop("id", None)
        meta.pop("active", None)
        with open(os.path.join(self.path(wid), "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)

    def check_delete(self, wid: str) -> None:
        """能不能删：不能删时抛 ValueError / KeyError（调用方要在关闭数据库之前先检查）。"""
        if wid == DEFAULT_ID:
            raise ValueError("默认工作区不能删除")
        if wid == self.active:
            raise ValueError("不能删除当前正在使用的工作区，先切换到别的比赛")
        if not self.exists(wid):
            raise KeyError(wid)

    def delete(self, wid: str) -> None:
        self.check_delete(wid)
        path = self.path(wid)
        # 先改名成一个不会被列出来的名字再删：删到一半失败也不会留下一个缺文件的"坏工作区"
        doomed = path + f".deleted-{int(time.time())}"
        os.rename(path, doomed)

        def _retry_writable(func, p, _exc):
            # Windows 上只读文件（git 对象、保留了只读属性的附件）删不掉：去掉只读再试一次
            try:
                os.chmod(p, 0o700)
                func(p)
            except OSError:
                pass
        shutil.rmtree(doomed, onerror=_retry_writable)
        if os.path.exists(doomed):
            raise OSError(f"工作区已移除，但有文件没删干净（可手动删除 {doomed}）")
