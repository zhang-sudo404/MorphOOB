"""Public OOB callback providers (dnslog.cn / webhook.site) for ``--oob-provider``.

Why: when hosting a target-reachable callback listener directly is not practical
in a user's network environment, these optional providers give
the target a public canary address it *can* reach and expose the same duck-typed
interface the orchestrator/investigator use on ``EngineClient``:

    register_probe / morph_probe / mark_dispatched / events / health / close

Trade-offs compared to morphoobd:

* ``dnslog``       — dnslog.cn, DNS-only telemetry (classification ``dns_only``);
  no HTTP response content, but the DNS lookup proves the server-side fetch.
* ``webhook.site`` — per-scan inbox, blind HTTP callbacks (``blind_http``) with
  method / headers / UA / query; no dynamic response morphing and the requests
  API is rate-limited (we poll with a cache + 429 backoff).

Public services cannot morph responses, so ``morph_probe`` merely records the
requested profile and returns it (no 302 / PNG / Challenge handshake support).
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx

from .models import Profile

BEIJING = timezone(timedelta(hours=8))
WEBHOOK_MAX_BODY = 4096


def _now_ms() -> int:
    return int(time.time() * 1000)


def _new_probe_id() -> str:
    return "p" + secrets.token_hex(5)


def _normalize_profile(profile: Profile | dict[str, Any] | None) -> dict[str, Any]:
    if isinstance(profile, Profile):
        prof = profile.public_dict()
    elif isinstance(profile, dict):
        prof = {k: v for k, v in profile.items() if v is not None}
    else:
        prof = {"kind": "text"}
    prof.setdefault("kind", "text")
    prof["canary_token"] = prof.get("canary_token") or ("MOB_" + secrets.token_hex(6).upper())
    return prof


class PublicOobProvider:
    """Shared probe bookkeeping for public callback services."""

    provider = "public"
    supports_morph: bool = False
    supports_redirect: bool = False
    supports_custom_body: bool = False

    def __init__(self, *, timeout: float = 20.0, http: httpx.Client | None = None):
        self._lock = threading.Lock()
        self._probes: dict[str, dict[str, Any]] = {}
        # ``http`` is injectable so tests can drive the provider with httpx.MockTransport.
        self._http = http or httpx.Client(
            timeout=httpx.Timeout(timeout, connect=10.0),
            trust_env=False,
            follow_redirects=True,
        )
        self.base_url = ""

    # -- probe registry ---------------------------------------------------
    def _store_probe(
        self,
        probe_id: str | None,
        *,
        endpoint: str,
        carrier: str,
        field: str,
        profile: Profile | dict[str, Any] | None,
        url: str,
        redirect_url: str,
    ) -> dict[str, Any]:
        pid = probe_id or _new_probe_id()
        prof = _normalize_profile(profile)
        with self._lock:
            self._probes[pid] = {
                "id": pid,
                "endpoint": endpoint,
                "carrier": carrier,
                "field": field,
                "profile": prof,
                "dispatched_at_ms": 0,
                "created_at_ms": _now_ms(),
                "url": url,
                "redirect_url": redirect_url,
            }
        return {
            "id": pid,
            "probe": {"id": pid, "profile": prof},
            "url": url,
            "redirect_url": redirect_url,
        }

    def morph_probe(self, probe_id: str, profile: Profile | dict[str, Any]) -> dict[str, Any]:
        prof = _normalize_profile(profile)
        with self._lock:
            rec = self._probes.get(probe_id)
            if rec is None:
                raise KeyError(f"probe not found: {probe_id}")
            rec["profile"] = prof
        return {"id": probe_id, "probe": {"id": probe_id, "profile": prof}}

    def mark_dispatched(self, probe_id: str) -> dict[str, Any]:
        now = _now_ms()
        with self._lock:
            rec = self._probes.get(probe_id)
            if rec is None:
                return {"id": probe_id, "dispatched_at_ms": 0}
            rec["dispatched_at_ms"] = now
        return {"id": probe_id, "dispatched_at_ms": now}

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": self.provider,
            "base_url": self.base_url,
            "oob_provider": self.provider,
            "capabilities": {
                "morph": self.supports_morph,
                "redirect": self.supports_redirect,
                "custom_body": self.supports_custom_body,
            },
        }

    def close(self) -> None:
        try:
            self._http.close()
        except Exception:
            pass

    # -- shared helpers ---------------------------------------------------
    def _dispatch_and_latency(self, pid: str, received_ms: int) -> int:
        with self._lock:
            rec = self._probes.get(pid)
        if not rec:
            return 0
        dispatched = int(rec.get("dispatched_at_ms") or 0)
        if not dispatched or not received_ms:
            return 0
        return max(0, int(received_ms) - dispatched)


class DnslogProvider(PublicOobProvider):
    """dnslog.cn: every probe gets its own sub-domain ``<probe_id>.<domain>``."""

    provider = "dnslog"
    API = "http://www.dnslog.cn"

    def __init__(self, *, timeout: float = 20.0, http: httpx.Client | None = None):
        super().__init__(timeout=timeout, http=http)
        self._records: dict[str, dict[str, Any]] = {}
        # Optional API base override, e.g. an SSH local forward to a network
        # where dnslog.cn is reachable: MORPHOOB_DNSLOG_API=http://127.0.0.1:11080
        self.api = (os.getenv("MORPHOOB_DNSLOG_API") or self.API).rstrip("/")
        try:
            resp = self._http.get(self.api + "/getdomain.php")
            resp.raise_for_status()
            domain = resp.text.strip()
        except Exception as exc:  # noqa: BLE001 - surface a clear CLI error
            raise RuntimeError(f"dnslog.cn getdomain.php failed: {exc}") from exc
        if "." not in domain or " " in domain:
            raise RuntimeError(f"dnslog.cn returned an unexpected domain: {domain!r}")
        self._domain = domain
        self.base_url = f"http://{domain}"

    def register_probe(
        self,
        *,
        endpoint: str = "",
        carrier: str = "",
        field: str = "",
        profile: Profile | dict[str, Any] | None = None,
        probe_id: str | None = None,
    ) -> dict[str, Any]:
        pid = probe_id or _new_probe_id()
        host = f"{pid}.{self._domain}"
        return self._store_probe(
            pid,
            endpoint=endpoint,
            carrier=carrier,
            field=field,
            profile=profile,
            url=f"http://{host}/c/{pid}",
            redirect_url=f"http://{host}/r/{pid}",
        )

    @staticmethod
    def _parse_record_time(text: str) -> int:
        try:
            dt = datetime.strptime(str(text).strip(), "%Y-%m-%d %H:%M:%S")
            return int(dt.replace(tzinfo=BEIJING).timestamp() * 1000)
        except Exception:
            return 0

    def events(
        self,
        probe_id: str | None = None,
        protocol: str | None = None,
        since_ms: int | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        if protocol and protocol.lower() != "dns":
            return []
        try:
            resp = self._http.get(self.api + "/getrecords.php")
            resp.raise_for_status()
            rows = resp.json()
        except Exception:
            rows = []
        if not isinstance(rows, list):
            rows = []
        now = _now_ms()
        out: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) < 3:
                continue
            host, ip, stamp = str(row[0]), str(row[1]), str(row[2])
            label = host.split(".", 1)[0].strip().lower()
            with self._lock:
                rec = self._probes.get(label)
            if rec is None:
                continue
            if probe_id and label != probe_id.lower():
                continue
            event_id = f"dnslog:{host}|{ip}|{stamp}"
            with self._lock:
                ev = self._records.get(event_id)
            if ev is None:
                received_ms = self._parse_record_time(stamp) or now
                ev = {
                    "event_id": event_id,
                    "probe_id": rec["id"],
                    "protocol": "dns",
                    "method": "",
                    "path": "",
                    "query_name": host,
                    "query_type": "A",
                    "remote_ip": ip,
                    "user_agent": "",
                    "latency_ms": self._dispatch_and_latency(rec["id"], received_ms),
                    "hop": 1,
                    "served_kind": "",
                    "received_at_ms": received_ms,
                    "headers": {},
                    "request_body": "",
                }
                with self._lock:
                    self._records[event_id] = ev
            out.append(dict(ev))
        out.sort(key=lambda e: int(e.get("received_at_ms") or 0))
        if since_ms:
            out = [e for e in out if int(e.get("received_at_ms") or 0) >= since_ms]
        return out[-limit:] if limit else out


class WebhookSiteProvider(PublicOobProvider):
    """webhook.site: one inbox per scan, probe id encoded in the URL path."""

    provider = "webhook.site"
    API = "https://webhook.site"

    def __init__(
        self,
        *,
        timeout: float = 20.0,
        min_poll_interval: float = 1.5,
        http: httpx.Client | None = None,
    ):
        super().__init__(timeout=timeout, http=http)
        self._min_poll_interval = float(min_poll_interval)
        self._poll_lock = threading.Lock()
        self._last_poll = 0.0
        self._backoff_until = 0.0
        self._cache: list[dict[str, Any]] = []
        self._records: dict[str, dict[str, Any]] = {}
        self._forced_once: set[str] = set()
        try:
            resp = self._http.post(self.API + "/token", json={})
            resp.raise_for_status()
            token = resp.json()
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"webhook.site token creation failed: {exc}") from exc
        uuid = str((token or {}).get("uuid") or "")
        if not uuid:
            raise RuntimeError("webhook.site did not return a token uuid")
        self._uuid = uuid
        self.base_url = f"https://webhook.site/{uuid}"

    def register_probe(
        self,
        *,
        endpoint: str = "",
        carrier: str = "",
        field: str = "",
        profile: Profile | dict[str, Any] | None = None,
        probe_id: str | None = None,
    ) -> dict[str, Any]:
        pid = probe_id or _new_probe_id()
        return self._store_probe(
            pid,
            endpoint=endpoint,
            carrier=carrier,
            field=field,
            profile=profile,
            url=f"{self.base_url}/c/{pid}",
            redirect_url=f"{self.base_url}/r/{pid}",
        )

    @staticmethod
    def _parse_created_at(text: Any) -> int:
        raw = str(text or "").strip()
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                dt = datetime.strptime(raw, fmt)
                return int(dt.replace(tzinfo=timezone.utc).timestamp() * 1000)
            except ValueError:
                continue
        return 0

    def _poll(self, *, force: bool = False) -> None:
        now = time.time()
        if now < self._backoff_until:
            return
        if not force and now - self._last_poll < self._min_poll_interval:
            return
        # Workers>1 call events() concurrently: let one thread refresh the cache
        # while the others return the current cache instead of racing into 429s.
        # A forced refresh (first empty result for a probe) waits for an in-flight
        # poll to finish so it reads data taken after that poll completed.
        if force:
            acquired = self._poll_lock.acquire(timeout=10.0)
        else:
            acquired = self._poll_lock.acquire(blocking=False)
        if not acquired:
            return
        try:
            now = time.time()
            if now < self._backoff_until:
                return
            if not force and now - self._last_poll < self._min_poll_interval:
                return
            self._last_poll = now
            try:
                resp = self._http.get(
                    f"{self.API}/token/{self._uuid}/requests", params={"sorting": "newest"}
                )
            except Exception:
                return
            if resp.status_code == 429:
                # Free inbox: be polite after a rate-limit response, keep serving cache.
                self._backoff_until = now + 20.0
                return
            if resp.status_code >= 400:
                return
            try:
                data = resp.json()
            except ValueError:
                return
            rows = data.get("data") if isinstance(data, dict) else None
            if isinstance(rows, list):
                self._cache = rows
        finally:
            self._poll_lock.release()

    def _collect(
        self, probe_id: str | None, since_ms: int | None, limit: int
    ) -> list[dict[str, Any]]:
        now = _now_ms()
        out: list[dict[str, Any]] = []
        for item in list(self._cache):
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "")
            try:
                parsed = urlsplit(url)
            except ValueError:
                continue
            segs = [s for s in parsed.path.split("/") if s]
            # /<token-uuid>/c/<probe_id>[.png] or /<token-uuid>/r/<probe_id>
            if len(segs) < 3 or segs[1] not in {"c", "r"}:
                continue
            label = segs[2].split(".", 1)[0].strip().lower()
            with self._lock:
                rec = self._probes.get(label)
            if rec is None:
                continue
            if probe_id and label != probe_id.lower():
                continue
            event_id = f"webhook:{item.get('uuid') or url}"
            with self._lock:
                ev = self._records.get(event_id)
            if ev is None:
                received_ms = self._parse_created_at(item.get("created_at")) or now
                query_obj = item.get("query")
                query_text = urlencode(query_obj) if isinstance(query_obj, dict) else ""
                headers_obj = item.get("headers")
                headers: dict[str, str] = {}
                if isinstance(headers_obj, dict):
                    for hk, hv in headers_obj.items():
                        headers[str(hk)] = ", ".join(str(x) for x in hv) if isinstance(hv, list) else str(hv)
                ev = {
                    "event_id": event_id,
                    "probe_id": rec["id"],
                    "protocol": "http",
                    "method": str(item.get("method") or ""),
                    "path": "/" + "/".join(segs[1:]),
                    "query": query_text,
                    "host": parsed.hostname or "",
                    "remote_ip": str(item.get("ip") or ""),
                    "user_agent": str(item.get("user_agent") or ""),
                    "headers": headers,
                    "request_body": str(item.get("content") or "")[:WEBHOOK_MAX_BODY],
                    "hop": 1,
                    "served_kind": "",
                    "received_at_ms": received_ms,
                    "latency_ms": self._dispatch_and_latency(rec["id"], received_ms),
                }
                with self._lock:
                    self._records[event_id] = ev
            out.append(dict(ev))
        out.sort(key=lambda e: int(e.get("received_at_ms") or 0))
        if since_ms:
            out = [e for e in out if int(e.get("received_at_ms") or 0) >= since_ms]
        return out[-limit:] if limit else out

    def events(
        self,
        probe_id: str | None = None,
        protocol: str | None = None,
        since_ms: int | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        if protocol and protocol.lower() != "http":
            return []
        self._poll()
        out = self._collect(probe_id, since_ms, limit)
        if not out and probe_id:
            # First empty result for this probe: another worker's poll may have been
            # in flight (or the 1.5s poll gate may have been closed) before our
            # probe's callback landed. Force exactly one fresh read that waits for
            # any in-flight poll to finish, then re-collect.
            with self._lock:
                first_force = probe_id not in self._forced_once
                if first_force:
                    self._forced_once.add(probe_id)
            if first_force:
                self._poll(force=True)
                out = self._collect(probe_id, since_ms, limit)
        return out


def build_public_oob_client(provider: str) -> PublicOobProvider:
    """Factory for ``--oob-provider`` values (besides ``engine``)."""
    key = (provider or "").strip().lower()
    if key == "dnslog":
        return DnslogProvider()
    if key in {"webhook.site", "webhook", "webhooksite"}:
        return WebhookSiteProvider()
    raise ValueError(f"unknown oob provider: {provider!r}")
