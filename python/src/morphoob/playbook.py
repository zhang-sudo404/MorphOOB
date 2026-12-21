"""Extensible scenario playbook knowledge base for MorphOOB's adaptive agent.

Loads structured outbound-fetch scenario cards from playbooks/builtin.yaml
(covering 18 real-world web application outbound contract patterns) and allows
merging additional user-supplied YAML/JSON playbook files at runtime via
--playbooks without modifying core code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class AuditPlaybook:
    """One structured scenario pattern card retrieved by the adaptive agent."""

    id: str
    title: str
    summary: str
    signals: tuple[str, ...] = field(default_factory=tuple)
    recommended_actions: tuple[str, ...] = field(default_factory=tuple)
    oob_profiles: tuple[str, ...] = field(default_factory=tuple)

    def to_prompt_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "summary": self.summary,
            "recommended_actions": list(self.recommended_actions),
            "oob_profiles": list(self.oob_profiles),
        }


BUILTIN_YAML_PATH = Path(__file__).resolve().parent / "playbooks" / "builtin.yaml"


def load_custom_playbooks(path: str | Path) -> list[AuditPlaybook]:
    """Load playbook cards from a YAML or JSON file."""
    p = Path(path)
    raw_text = p.read_text(encoding="utf-8")
    data = json.loads(raw_text) if p.suffix.lower() == ".json" else yaml.safe_load(raw_text)
    items = data.get("playbooks", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("playbook file must contain a list or {'playbooks': [...]}")
    loaded: list[AuditPlaybook] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        pid = str(item.get("id") or f"custom_{idx + 1}").strip()
        title = str(item.get("title") or pid).strip()
        summary = " ".join(str(item.get("summary") or "").split())
        signals = tuple(str(s).strip().lower() for s in (item.get("signals") or []) if str(s).strip())
        actions = tuple(str(a).strip() for a in (item.get("recommended_actions") or []) if str(a).strip())
        profiles = tuple(str(k).strip().lower() for k in (item.get("oob_profiles") or []) if str(k).strip())
        if pid and summary:
            loaded.append(
                AuditPlaybook(
                    id=pid,
                    title=title,
                    summary=summary,
                    signals=signals,
                    recommended_actions=actions,
                    oob_profiles=profiles,
                )
            )
    return loaded


def _load_builtin_playbooks() -> tuple[AuditPlaybook, ...]:
    if BUILTIN_YAML_PATH.is_file():
        return tuple(load_custom_playbooks(BUILTIN_YAML_PATH))
    return ()


BUILTIN_PLAYBOOKS: tuple[AuditPlaybook, ...] = _load_builtin_playbooks()


class PlaybookRegistry:
    """In-memory registry for context-aware scenario playbook retrieval."""

    def __init__(self, playbooks: list[AuditPlaybook] | tuple[AuditPlaybook, ...] | None = None):
        self._playbooks: list[AuditPlaybook] = list(BUILTIN_PLAYBOOKS)
        if playbooks:
            existing = {p.id for p in self._playbooks}
            for pb in playbooks:
                if pb.id in existing:
                    self._playbooks = [p for p in self._playbooks if p.id != pb.id]
                self._playbooks.append(pb)
                existing.add(pb.id)

    def all(self) -> list[AuditPlaybook]:
        return list(self._playbooks)

    def get(self, playbook_id: str) -> AuditPlaybook | None:
        for pb in self._playbooks:
            if pb.id == playbook_id:
                return pb
        return None

    def retrieve(
        self,
        *,
        query_text: str = "",
        status: int | None = None,
        response_body: str = "",
        oob_events: list[dict[str, Any]] | None = None,
        top_k: int = 3,
    ) -> list[AuditPlaybook]:
        """Rank and return the most relevant playbook cards for current observations."""
        parts: list[str] = [query_text or "", response_body or ""]
        if status is not None:
            parts.append(str(status))
        for ev in oob_events or []:
            parts.append(str(ev.get("method") or ""))
            parts.append(str(ev.get("path") or ""))
            parts.append(str(ev.get("query") or ""))
            parts.append(str(ev.get("request_body") or ""))
            parts.append(str(ev.get("user_agent") or ""))
        haystack = " ".join(parts).lower()
        tokens = set(re.findall(r"[a-z0-9_.-]{3,}", haystack))

        has_body_cb = any(bool(ev.get("request_body")) for ev in (oob_events or []))
        has_query_challenge_cb = any(
            any(k in str(ev.get("query") or "").lower() for k in ("echostr", "challenge", "verify_token"))
            for ev in (oob_events or [])
        )
        has_head_cb = any(str(ev.get("method") or "").upper() == "HEAD" for ev in (oob_events or []))

        scored: list[tuple[float, int, AuditPlaybook]] = []
        for idx, pb in enumerate(self._playbooks):
            score = 0.0
            for sig in pb.signals:
                sig_low = sig.lower()
                if sig_low in haystack:
                    if len(sig_low) >= 10:
                        score += 3.5
                    elif len(sig_low) >= 5:
                        score += 2.0
                    else:
                        score += 1.2
                elif sig_low in tokens:
                    score += 1.0

            # Structural boosts from live bidirectional observations.
            if pb.id == "webhook_challenge_handshake" and has_body_cb:
                score += 5.0
            if pb.id == "webhook_query_challenge_handshake" and has_query_challenge_cb:
                score += 5.5
            if pb.id == "strict_media_and_head_preflight" and has_head_cb:
                score += 4.5
            if pb.id == "soft_json_error_recovery" and status in {200, 201} and response_body:
                if re.search(
                    r'"(?:ok|success)"\s*:\s*false|"(?:error|errmsg)"\s*:|"code"\s*:\s*[1-9]',
                    response_body,
                    re.I,
                ):
                    score += 4.5
            if pb.id == "async_background_worker" and status == 202:
                score += 4.5
            if pb.id == "method_and_header_mismatch" and status in {405, 406, 415}:
                score += 4.0

            if score > 0:
                scored.append((score, -idx, pb))

        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        k = max(1, min(int(top_k or 3), len(self._playbooks) or 1))
        return [pb for _, _, pb in scored[:k]]
