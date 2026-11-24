"""多模态：view_image 让支持视觉的模型直接"看"附件里的图片（隐写/二维码/截图/验证码类 misc 题）。

工具本身只把图片读进 ctx.pending_images；agent 循环在本轮工具结果之后追加一条带图片的
user 消息，并在模型看过一次后把它替换成文字占位（省 token，也避免故障转移到不支持视觉的模型时报错）。
"""
from __future__ import annotations

import base64
import io
import os

from .core import _resolve
from .registry import Tool, ToolContext

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_PENDING = 3

_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
]


def sniff_mime(data: bytes) -> str:
    for magic, mime in _MAGIC:
        if data.startswith(magic):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return ""


def _convert_to_png(data: bytes) -> bytes | None:
    """BMP/TIFF/ICO 等模型不收的格式：装了 Pillow 就转成 PNG；没装返回 None。"""
    try:
        from PIL import Image  # type: ignore
    except ImportError:
        return None
    try:
        img = Image.open(io.BytesIO(data))
        if getattr(img, "n_frames", 1) > 1:
            img.seek(0)
        out = io.BytesIO()
        img.convert("RGBA" if img.mode in ("RGBA", "LA", "P") else "RGB").save(out, format="PNG")
        return out.getvalue()
    except Exception:  # noqa: BLE001
        return None


async def _view_image(ctx: ToolContext, args: dict) -> str:
    path = str(args.get("path", ""))
    if not ctx.vision:
        return ("[error] 当前模型未开启图片输入（在「配置」→模型库里给支持视觉的模型勾选 vision）。"
                "可改用 zbarimg（二维码）/ tesseract（OCR）/ exiftool / binwalk / zsteg / stegsolve 等命令行工具。")
    full = _resolve(ctx, path)
    if not full or not os.path.isfile(full):
        return "[error] 文件不存在或路径越界（只能访问本题工作目录与附件目录）"
    size = os.path.getsize(full)
    if size > MAX_IMAGE_BYTES:
        return f"[error] 图片 {size} 字节超过 {MAX_IMAGE_BYTES} 上限；先缩放/裁剪（如用 Python PIL）再看。"
    with open(full, "rb") as f:
        data = f.read()
    mime = sniff_mime(data)
    if not mime:
        png = _convert_to_png(data)
        if png is None:
            return "[error] 不是 PNG/JPEG/GIF/WEBP，且未安装 Pillow 无法转换；先用工具转成 PNG 再看。"
        data, mime = png, "image/png"
    if len(ctx.pending_images) >= MAX_PENDING:
        return f"[error] 本轮最多附 {MAX_PENDING} 张图片"
    url = f"data:{mime};base64,{base64.b64encode(data).decode()}"
    ctx.pending_images.append((path, url))
    await ctx.bb.add_event(ctx.agent_name, "tool_call", f"🖼 查看图片 {path}", ctx.challenge.id)
    note = str(args.get("question", "") or "")
    return f"已加载图片 {path}（{mime}，{len(data)} 字节），图片内容将随下一条消息给你。{('关注点：' + note) if note else ''}"


def build_media_tools() -> list:
    return [
        Tool("view_image",
             "查看本题目录里的一张图片（需当前模型支持视觉）。适合二维码、截图、图片隐写线索、验证码等。"
             "看完后图片会从上下文移除，必要时把关键信息用 record_fact 记下。",
             {"type": "object", "properties": {
                 "path": {"type": "string"},
                 "question": {"type": "string", "description": "可选：想重点看什么"}},
              "required": ["path"]},
             _view_image),
    ]
