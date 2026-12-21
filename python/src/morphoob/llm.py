"""Minimal OpenAI-compatible JSON chat client used by the three agents.

The agents work fully without an LLM (deterministic heuristics). When an API
key is configured they add semantic planning, error-driven repair suggestions
and triage notes on top of the same evidence pipeline.
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_MODEL = "deepseek-chat"
DEFAULT_BASE_URL = "https://api.deepseek.com/v1"


def _read_dotenv_values(dotenv_path: Path | None = None) -> dict[str, str]:
    """Read key=value pairs from a local .env file without mutating os.environ."""
    candidates: list[Path] = []
    if dotenv_path is not None:
        candidates.append(dotenv_path)
    else:
        try:
            candidates.append(Path.cwd() / ".env")
        except OSError:
            pass
        here = Path(__file__).resolve()
        try:
            root_env = here.parents[3] / ".env"
            if root_env not in candidates:
                candidates.append(root_env)
        except IndexError:
            pass
    out: dict[str, str] = {}
    for p in candidates:
        try:
            if not p.is_file():
                continue
            for raw_line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in {'"', "'"}:
                    v = v[1:-1]
                if k and v and k not in out:
                    out[k] = v
        except OSError:
            continue
    return out


@dataclass
class LLMSettings:
    enabled: bool = False
    model: str = DEFAULT_MODEL
    base_url: str = DEFAULT_BASE_URL
    api_key: str = ""
    temperature: float = 0.1
    timeout: float = 60.0

    @classmethod
    def from_env(
        cls,
        *,
        enabled: bool = True,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        dotenv_path: Path | None = None,
    ) -> "LLMSettings":
        dotenv = _read_dotenv_values(dotenv_path) if enabled else {}

        def _env(name: str) -> str:
            return os.getenv(name) or dotenv.get(name) or ""

        key = (
            api_key
            or _env("MORPHOOB_LLM_API_KEY")
            or _env("OPENAI_API_KEY")
            or _env("DEEPSEEK_API_KEY")
            or ""
        )
        base = (
            base_url
            or _env("MORPHOOB_LLM_BASE_URL")
            or _env("OPENAI_BASE_URL")
            or DEFAULT_BASE_URL
        )
        mdl = model or _env("MORPHOOB_LLM_MODEL") or DEFAULT_MODEL
        no_llm = _env("MORPHOOB_NO_LLM").strip().lower() in {"1", "true", "yes", "on"}
        return cls(
            enabled=bool(enabled and key and not no_llm),
            model=mdl,
            base_url=base.rstrip("/"),
            api_key=key,
        )


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Parse a JSON object from raw model output, tolerating code fences."""
    if not text:
        return None
    raw = text.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        value = json.loads(raw)
        return value if isinstance(value, dict) else None
    except json.JSONDecodeError:
        pass
    start = raw.find("{")
    end = raw.rfind("}")
    if start >= 0 and end > start:
        try:
            value = json.loads(raw[start : end + 1])
            return value if isinstance(value, dict) else None
        except json.JSONDecodeError:
            return None
    return None


class LLMClient:
    """Thin wrapper around OpenAI-compatible chat completions (JSON mode)."""

    def __init__(self, settings: LLMSettings):
        self.settings = settings
        self.last_error: str | None = None
        self.last_raw: str = ""
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.max_calls: int | None = None
        self._client: Any = None
        self._lock = threading.Lock()

    def usage_snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "calls": int(self.calls),
                "prompt_tokens": int(self.prompt_tokens),
                "completion_tokens": int(self.completion_tokens),
                "total_tokens": int(self.total_tokens),
            }

    @property
    def available(self) -> bool:
        return bool(self.settings.enabled and self.settings.api_key)

    def _get_client(self) -> Any:
        with self._lock:
            if self._client is not None:
                return self._client
            from openai import OpenAI  # imported lazily so the no-LLM path has no dependency

            self._client = OpenAI(
                api_key=self.settings.api_key,
                base_url=self.settings.base_url,
                timeout=self.settings.timeout,
            )
            return self._client

    def chat_messages_json(
        self, messages: list[dict[str, str]], *, max_tokens: int = 2000
    ) -> dict[str, Any] | None:
        if not self.available:
            return None
        if self.max_calls is not None and self.calls >= self.max_calls:
            with self._lock:
                self.last_error = f"LLM call budget exhausted ({self.max_calls} calls)"
            return None
        with self._lock:
            self.calls += 1
        try:
            client = self._get_client()
            try:
                resp = client.chat.completions.create(
                    model=self.settings.model,
                    messages=messages,
                    temperature=self.settings.temperature,
                    max_tokens=max_tokens,
                    response_format={"type": "json_object"},
                )
            except Exception as first_exc:  # some providers reject response_format
                if "response_format" not in str(first_exc).lower():
                    raise
                resp = client.chat.completions.create(
                    model=self.settings.model,
                    messages=messages,
                    temperature=self.settings.temperature,
                    max_tokens=max_tokens,
                )
            content = (resp.choices[0].message.content or "") if resp.choices else ""
            usage = getattr(resp, "usage", None)
            p_tok = int(getattr(usage, "prompt_tokens", 0) or 0) if usage is not None else 0
            c_tok = int(getattr(usage, "completion_tokens", 0) or 0) if usage is not None else 0
            t_tok = int(getattr(usage, "total_tokens", 0) or 0) if usage is not None else 0
            if t_tok == 0 and (p_tok or c_tok):
                t_tok = p_tok + c_tok
            parsed = extract_json_object(content)
            with self._lock:
                self.prompt_tokens += p_tok
                self.completion_tokens += c_tok
                self.total_tokens += t_tok
                self.last_raw = content
                self.last_error = None if parsed is not None else "model output was not a JSON object"
            return parsed
        except Exception as exc:  # keep the scan running on any provider failure
            with self._lock:
                self.last_raw = ""
                self.last_error = f"{type(exc).__name__}: {exc}"
            return None

    def chat_json(self, system: str, user: str, *, max_tokens: int = 2000) -> dict[str, Any] | None:
        return self.chat_messages_json(
            [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            max_tokens=max_tokens,
        )
