"""密钥存储后端。

- db（默认）：API Key / Cookie / Token / Webhook 等存在本地 SQLite，页面上只显示"已配置"。
- keyring：存进操作系统钥匙串（macOS 钥匙串 / Windows 凭据管理器 / Linux Secret Service），
  数据库里只留一个引用 "keyring:<名字>"，用到时再取。需要 `pip install keyring`。
"""
from __future__ import annotations

import logging

log = logging.getLogger("ctfswarm.secrets")

SERVICE = "ctf-swarm"
REF_PREFIX = "keyring:"
BACKENDS = ("db", "keyring")

_backend = "db"
_impl = None          # 测试时可注入一个实现了 get/set/delete_password 的对象


def set_backend(name: str) -> None:
    global _backend
    _backend = name if name in BACKENDS else "db"


def backend() -> str:
    return _backend


def set_impl(impl) -> None:
    global _impl
    _impl = impl


def _kr():
    if _impl is not None:
        return _impl
    import keyring  # type: ignore
    return keyring


def keyring_available() -> tuple:
    """返回 (是否可用, 说明)。"""
    try:
        kr = _kr()
    except ImportError:
        return False, "没有安装 keyring：pip install keyring（或 pip install \".[keyring]\"）"
    if _impl is not None:
        return True, "测试实现"
    try:
        backend_obj = kr.get_keyring()
        name = f"{type(backend_obj).__module__}.{type(backend_obj).__name__}"
        if "fail" in name.lower() or "null" in name.lower():
            return False, f"系统里没有可用的钥匙串后端（{name}）。无桌面环境的 Linux 服务器通常没有。"
        return True, name
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def is_ref(value) -> bool:
    return isinstance(value, str) and value.startswith(REF_PREFIX)


def store(name: str, value: str) -> str:
    """按当前后端保存：keyring 模式返回引用，db 模式原样返回。"""
    if _backend != "keyring" or not value or is_ref(value):
        return value
    _kr().set_password(SERVICE, name, value)
    return REF_PREFIX + name


def resolve(value) -> str:
    """把引用换成真实值（取不到返回空串，调用方会当作"没配置"）。"""
    if not is_ref(value):
        return value or ""
    try:
        return _kr().get_password(SERVICE, value[len(REF_PREFIX):]) or ""
    except Exception as e:  # noqa: BLE001
        log.warning("从钥匙串读取 %s 失败: %s", value, e)
        return ""


def resolve_strict(value) -> str:
    """同 resolve，但钥匙串读不出来（后端出错 / 条目不存在）时抛异常：迁移密钥时不能把"读失败"当成"空"写回去。"""
    if not is_ref(value):
        return value or ""
    got = _kr().get_password(SERVICE, value[len(REF_PREFIX):])
    if not got:
        raise KeyError(value)
    return got


def delete(value) -> None:
    if is_ref(value):
        try:
            _kr().delete_password(SERVICE, value[len(REF_PREFIX):])
        except Exception:  # noqa: BLE001
            pass
