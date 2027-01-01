"""
LLM Client Infrastructure - Unified interface for all LLM providers.

Supports:
- Local vLLM (CodeLlama, DeepSeek-Coder, Mistral, etc.)
- OpenAI (GPT-4, GPT-3.5)
- Anthropic (Claude 3 Opus/Sonnet/Haiku)
- Azure OpenAI
- Custom endpoints
"""
from __future__ import annotations

import asyncio
import json
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, AsyncIterator, Dict, List, Optional, Union

import aiohttp


class LLMProvider(str, Enum):
    """Supported LLM providers."""
    VLLM = "vllm"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    AZURE_OPENAI = "azure_openai"
    OLLAMA = "ollama"
    CUSTOM = "custom"


@dataclass
class LLMMessage:
    """A message in the conversation."""
    role: str  # system, user, assistant, tool
    content: str
    name: Optional[str] = None
    tool_calls: Optional[List[Dict]] = None
    tool_call_id: Optional[str] = None


@dataclass
class LLMResponse:
    """Response from LLM."""
    content: str
    model: str
    usage: Dict[str, int]
    finish_reason: str
    tool_calls: Optional[List[Dict]] = None
    raw_response: Optional[Dict] = None


@dataclass
class LLMConfig:
    """Configuration for LLM client."""
    provider: LLMProvider
    model: str
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    organization: Optional[str] = None
    timeout: float = 120.0
    max_retries: int = 3
    temperature: float = 0.1
    top_p: float = 0.95
    max_tokens: int = 8192
    # vLLM specific
    vllm_gpu_memory_utilization: float = 0.9
    vllm_max_model_len: int = 8192
    # Reasoning specific
    enable_reasoning: bool = True
    reasoning_budget: int = 4096


class LLMClientBase(ABC):
    """Abstract base class for LLM clients."""

    def __init__(self, config: LLMConfig):
        self.config = config
        self._session: Optional[aiohttp.ClientSession] = None

    @abstractmethod
    async def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        tool_choice: Optional[str] = None,
        **kwargs
    ) -> LLMResponse:
        """Complete a chat conversation."""
        pass

    @abstractmethod
    async def stream_complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        """Stream completion tokens."""
        pass

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.config.timeout)
            self._session = aiohttp.ClientSession(timeout=timeout)
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    def _prepare_messages(self, messages: List[LLMMessage]) -> List[Dict]:
        return [
            {
                "role": m.role,
                "content": m.content,
                **({"name": m.name} if m.name else {}),
                **({"tool_calls": m.tool_calls} if m.tool_calls else {}),
                **({"tool_call_id": m.tool_call_id} if m.tool_call_id else {}),
            }
            for m in messages
        ]


class VLLMClient(LLMClientBase):
    """Client for local vLLM server."""

    async def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        tool_choice: Optional[str] = None,
        **kwargs
    ) -> LLMResponse:
        session = await self._get_session()
        url = f"{self.config.base_url}/v1/chat/completions"

        payload = {
            "model": self.config.model,
            "messages": self._prepare_messages(messages),
            "temperature": kwargs.get("temperature", self.config.temperature),
            "top_p": kwargs.get("top_p", self.config.top_p),
            "max_tokens": kwargs.get("max_tokens", self.config.max_tokens),
            "stream": False,
        }

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"

        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        for attempt in range(self.config.max_retries):
            try:
                async with session.post(url, json=payload, headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        choice = data["choices"][0]
                        return LLMResponse(
                            content=choice["message"].get("content", ""),
                            model=data["model"],
                            usage=data.get("usage", {}),
                            finish_reason=choice.get("finish_reason", "stop"),
                            tool_calls=choice["message"].get("tool_calls"),
                            raw_response=data,
                        )
                    else:
                        error = await resp.text()
                        raise Exception(f"vLLM error {resp.status}: {error}")
            except Exception as e:
                if attempt == self.config.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)

        raise Exception("Max retries exceeded")

    async def stream_complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        session = await self._get_session()
        url = f"{self.config.base_url}/v1/chat/completions"

        payload = {
            "model": self.config.model,
            "messages": self._prepare_messages(messages),
            "temperature": kwargs.get("temperature", self.config.temperature),
            "top_p": kwargs.get("top_p", self.config.top_p),
            "max_tokens": kwargs.get("max_tokens", self.config.max_tokens),
            "stream": True,
        }

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"

        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"

        async with session.post(url, json=payload, headers=headers) as resp:
            async for line in resp.content:
                line = line.decode("utf-8").strip()
                if line.startswith("data: "):
                    data = line[6:]
                    if data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data)
                        delta = chunk["choices"][0].get("delta", {})
                        if "content" in delta:
                            yield delta["content"]
                    except json.JSONDecodeError:
                        continue


class OpenAIClient(LLMClientBase):
    """Client for OpenAI API."""

    async def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        tool_choice: Optional[str] = None,
        **kwargs
    ) -> LLMResponse:
        session = await self._get_session()
        url = f"{self.config.base_url or 'https://api.openai.com'}/v1/chat/completions"

        payload = {
            "model": self.config.model,
            "messages": self._prepare_messages(messages),
            "temperature": kwargs.get("temperature", self.config.temperature),
            "top_p": kwargs.get("top_p", self.config.top_p),
            "max_tokens": kwargs.get("max_tokens", self.config.max_tokens),
        }

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key or os.getenv('OPENAI_API_KEY')}",
        }
        if self.config.organization:
            headers["OpenAI-Organization"] = self.config.organization

        for attempt in range(self.config.max_retries):
            try:
                async with session.post(url, json=payload, headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        choice = data["choices"][0]
                        return LLMResponse(
                            content=choice["message"].get("content", ""),
                            model=data["model"],
                            usage=data.get("usage", {}),
                            finish_reason=choice.get("finish_reason", "stop"),
                            tool_calls=choice["message"].get("tool_calls"),
                            raw_response=data,
                        )
                    elif resp.status == 429:
                        await asyncio.sleep(2 ** attempt)
                        continue
                    else:
                        error = await resp.text()
                        raise Exception(f"OpenAI error {resp.status}: {error}")
            except Exception as e:
                if attempt == self.config.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)

        raise Exception("Max retries exceeded")

    async def stream_complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        session = await self._get_session()
        url = f"{self.config.base_url or 'https://api.openai.com'}/v1/chat/completions"

        payload = {
            "model": self.config.model,
            "messages": self._prepare_messages(messages),
            "temperature": kwargs.get("temperature", self.config.temperature),
            "top_p": kwargs.get("top_p", self.config.top_p),
            "max_tokens": kwargs.get("max_tokens", self.config.max_tokens),
            "stream": True,
        }

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice or "auto"

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.config.api_key or os.getenv('OPENAI_API_KEY')}",
        }

        async with session.post(url, json=payload, headers=headers) as resp:
            async for line in resp.content:
                line = line.decode("utf-8").strip()
                if line.startswith("data: "):
                    data = line[6:]
                    if data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data)
                        delta = chunk["choices"][0].get("delta", {})
                        if "content" in delta:
                            yield delta["content"]
                    except json.JSONDecodeError:
                        continue


class AnthropicClient(LLMClientBase):
    """Client for Anthropic Claude API."""

    async def complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        tool_choice: Optional[str] = None,
        **kwargs
    ) -> LLMResponse:
        session = await self._get_session()
        url = f"{self.config.base_url or 'https://api.anthropic.com'}/v1/messages"

        # Convert to Anthropic format
        system_prompt = ""
        anthropic_messages = []
        for m in messages:
            if m.role == "system":
                system_prompt = m.content
            else:
                anthropic_messages.append({"role": m.role, "content": m.content})

        payload = {
            "model": self.config.model,
            "messages": anthropic_messages,
            "max_tokens": kwargs.get("max_tokens", self.config.max_tokens),
            "temperature": kwargs.get("temperature", self.config.temperature),
            "top_p": kwargs.get("top_p", self.config.top_p),
        }

        if system_prompt:
            payload["system"] = system_prompt

        if tools:
            payload["tools"] = self._convert_tools_anthropic(tools)

        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.config.api_key or os.getenv("ANTHROPIC_API_KEY"),
            "anthropic-version": "2023-06-01",
        }

        for attempt in range(self.config.max_retries):
            try:
                async with session.post(url, json=payload, headers=headers) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        content = ""
                        tool_calls = None
                        for block in data.get("content", []):
                            if block["type"] == "text":
                                content += block["text"]
                            elif block["type"] == "tool_use":
                                if tool_calls is None:
                                    tool_calls = []
                                tool_calls.append({
                                    "id": block["id"],
                                    "type": "function",
                                    "function": {
                                        "name": block["name"],
                                        "arguments": json.dumps(block["input"]),
                                    },
                                })
                        return LLMResponse(
                            content=content,
                            model=data["model"],
                            usage={
                                "input_tokens": data["usage"]["input_tokens"],
                                "output_tokens": data["usage"]["output_tokens"],
                            },
                            finish_reason=data.get("stop_reason", "end_turn"),
                            tool_calls=tool_calls,
                            raw_response=data,
                        )
                    elif resp.status == 429:
                        await asyncio.sleep(2 ** attempt)
                        continue
                    else:
                        error = await resp.text()
                        raise Exception(f"Anthropic error {resp.status}: {error}")
            except Exception as e:
                if attempt == self.config.max_retries - 1:
                    raise
                await asyncio.sleep(2 ** attempt)

        raise Exception("Max retries exceeded")

    def _convert_tools_anthropic(self, tools: List[Dict]) -> List[Dict]:
        """Convert OpenAI tool format to Anthropic."""
        anthropic_tools = []
        for tool in tools:
            if tool["type"] == "function":
                func = tool["function"]
                anthropic_tools.append({
                    "name": func["name"],
                    "description": func.get("description", ""),
                    "input_schema": func.get("parameters", {"type": "object", "properties": {}}),
                })
        return anthropic_tools

    async def stream_complete(
        self,
        messages: List[LLMMessage],
        tools: Optional[List[Dict]] = None,
        **kwargs
    ) -> AsyncIterator[str]:
        # Anthropic streaming is more complex - simplified for now
        response = await self.complete(messages, tools, **kwargs)
        yield response.content


class LLMClientFactory:
    """Factory for creating LLM clients."""

    _clients: Dict[LLMProvider, type] = {
        LLMProvider.VLLM: VLLMClient,
        LLMProvider.OPENAI: OpenAIClient,
        LLMProvider.ANTHROPIC: AnthropicClient,
        # LLMProvider.AZURE_OPENAI: AzureOpenAIClient,
        # LLMProvider.OLLAMA: OllamaClient,
    }

    @classmethod
    def create(cls, config: LLMConfig) -> LLMClientBase:
        client_class = cls._clients.get(config.provider)
        if not client_class:
            raise ValueError(f"Unsupported provider: {config.provider}")
        return client_class(config)

    @classmethod
    def register(cls, provider: LLMProvider, client_class: type):
        cls._clients[provider] = client_class


async def create_llm_client(
    provider: Union[LLMProvider, str],
    model: str,
    **kwargs
) -> LLMClientBase:
    """Convenience function to create LLM client."""
    if isinstance(provider, str):
        provider = LLMProvider(provider.lower())
    config = LLMConfig(provider=provider, model=model, **kwargs)
    return LLMClientFactory.create(config)


# Default configurations for common models
DEFAULT_MODEL_CONFIGS = {
    # Local models (vLLM)
    "codellama-70b": LLMConfig(
        provider=LLMProvider.VLLM,
        model="codellama/CodeLlama-70b-Instruct-hf",
        base_url="http://localhost:8000",
        temperature=0.1,
        max_tokens=8192,
    ),
    "deepseek-coder-33b": LLMConfig(
        provider=LLMProvider.VLLM,
        model="deepseek-ai/deepseek-coder-33b-instruct",
        base_url="http://localhost:8000",
        temperature=0.1,
        max_tokens=8192,
    ),
    "mistral-7b": LLMConfig(
        provider=LLMProvider.VLLM,
        model="mistralai/Mistral-7B-Instruct-v0.3",
        base_url="http://localhost:8000",
        temperature=0.1,
        max_tokens=8192,
    ),
    # OpenAI
    "gpt-4-turbo": LLMConfig(
        provider=LLMProvider.OPENAI,
        model="gpt-4-turbo-preview",
        temperature=0.1,
        max_tokens=8192,
    ),
    "gpt-4o": LLMConfig(
        provider=LLMProvider.OPENAI,
        model="gpt-4o",
        temperature=0.1,
        max_tokens=8192,
    ),
    # Anthropic
    "claude-3-opus": LLMConfig(
        provider=LLMProvider.ANTHROPIC,
        model="claude-3-opus-20240229",
        temperature=0.1,
        max_tokens=8192,
    ),
    "claude-3-sonnet": LLMConfig(
        provider=LLMProvider.ANTHROPIC,
        model="claude-3-sonnet-20240229",
        temperature=0.1,
        max_tokens=8192,
    ),
}