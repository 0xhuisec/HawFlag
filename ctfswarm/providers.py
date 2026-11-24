"""LLM 供应商预设。

ctf-swarm 统一走 OpenAI 兼容协议，绝大多数供应商（含本地 vLLM/Ollama）都直接支持；
Claude、Gemini 也都提供官方的 OpenAI 兼容端点。这里只是把各家的 base_url 和常见
模型名做成**可编辑的预设**，页面选一下自动填，具体 base_url/model 都能手改。

注意：各家端点与模型名会随时间变化，这里给的是起点，最终以你账号可用的为准。
"""
from __future__ import annotations

PROVIDERS: list[dict] = [
    {"id": "openai", "name": "OpenAI (ChatGPT)",
     "base_url": "https://api.openai.com/v1",
     "models": ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "o3"]},
    {"id": "anthropic", "name": "Claude (Anthropic)",
     "base_url": "https://api.anthropic.com/v1",
     "models": ["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5", "claude-fable-5-2"]},
    {"id": "deepseek", "name": "DeepSeek",
     "base_url": "https://api.deepseek.com/v1",
     "models": ["deepseek-chat", "deepseek-reasoner"]},
    {"id": "glm", "name": "智谱 GLM",
     "base_url": "https://open.bigmodel.cn/api/paas/v4",
     "models": ["glm-4.6", "glm-4-plus", "glm-4-flash"]},
    {"id": "kimi", "name": "Kimi (Moonshot)",
     "base_url": "https://api.moonshot.cn/v1",
     "models": ["kimi-k2-0905-preview", "moonshot-v1-32k", "moonshot-v1-8k"]},
    {"id": "grok", "name": "Grok (xAI)",
     "base_url": "https://api.x.ai/v1",
     "models": ["grok-4", "grok-3", "grok-2-1212"]},
    {"id": "gemini", "name": "Gemini (Google)",
     "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
     "models": ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.0-flash"]},
    {"id": "qwen", "name": "通义千问 Qwen (DashScope)",
     "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
     "models": ["qwen-max", "qwen-plus", "qwen2.5-72b-instruct"]},
    {"id": "mimo", "name": "小米 MiMo",
     "base_url": "https://api-mimo.xiaomi.com/v1",
     "models": ["mimo-7b-rl"]},
    {"id": "local", "name": "本地 (vLLM / Ollama, OpenAI 兼容)",
     "base_url": "http://localhost:8000/v1",
     "models": ["(填你本地部署的模型名)"]},
    {"id": "custom", "name": "自定义端点",
     "base_url": "", "models": []},
]
