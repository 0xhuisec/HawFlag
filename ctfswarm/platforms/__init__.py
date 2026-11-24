"""CTF 平台适配器：CTFd / GZCTF / 自定义，统一 Cookie(或 token) 认证。"""
from __future__ import annotations

from .base import Platform, PlatformChallenge, SubmitResult, PLATFORM_TYPES
from .ctfd import CTFdPlatform
from .gzctf import GZCTFPlatform
from .generic import GenericPlatform

_REGISTRY = {"ctfd": CTFdPlatform, "gzctf": GZCTFPlatform, "generic": GenericPlatform}


def build_platform(conn: dict) -> Platform:
    """按连接配置实例化平台适配器。conn: {type, base_url, cookie, token, game_id, config}"""
    typ = (conn.get("type") or "ctfd").lower()
    cls = _REGISTRY.get(typ, GenericPlatform)
    return cls(
        base_url=conn.get("base_url", ""), cookie=conn.get("cookie", ""),
        token=conn.get("token", ""),
        game_id=conn.get("game_id", ""), config=conn.get("config") or {},
        submit_interval=conn.get("submit_interval"), max_download_mb=conn.get("max_download_mb"),
    )


__all__ = ["Platform", "PlatformChallenge", "SubmitResult", "PLATFORM_TYPES", "build_platform"]
