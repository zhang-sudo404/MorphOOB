from __future__ import annotations

import unittest
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from morphoob.engine import build_probe_url
from morphoob.models import CarrierPlan, InjectPoint, Profile, StepPlan
from morphoob.orchestrator import Orchestrator, ScanOptions
from morphoob.public_oob import (
    DnslogProvider,
    WebhookSiteProvider,
    build_public_oob_client,
)
from morphoob.triage import score_event

BEIJING = timezone(timedelta(hours=8))


class _DnslogHarness:
    """httpx.MockTransport fake for www.dnslog.cn (no network in unit tests)."""

    def __init__(self) -> None:
        self.records: list[list[str]] = []
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/getdomain.php":
            return httpx.Response(200, text="abc123.dnslog.cn")
        if request.url.path == "/getrecords.php":
            return httpx.Response(200, json=list(self.records))
        return httpx.Response(404)


class _WebhookHarness:
    """httpx.MockTransport fake for webhook.site token + requests API."""

    TOKEN = "11111111-2222-3333-4444-555555555555"

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/token":
            return httpx.Response(201, json={"uuid": self.TOKEN})
        if request.method == "GET" and request.url.path.endswith("/requests"):
            return httpx.Response(200, json={"data": list(self.requests), "total": len(self.requests)})
        return httpx.Response(404)


class DnslogProviderTests(unittest.TestCase):
    def test_probe_url_and_event_mapping(self) -> None:
        h = _DnslogHarness()
        prov = DnslogProvider(http=h.client)
        try:
            reg = prov.register_probe(
                endpoint="POST /api/x",
                carrier="direct_url",
                field="validateurl",
                profile=Profile(kind="text"),
            )
            pid = reg["id"]
            self.assertEqual(reg["url"], f"http://{pid}.abc123.dnslog.cn/c/{pid}")
            self.assertEqual(reg["redirect_url"], f"http://{pid}.abc123.dnslog.cn/r/{pid}")
            oob_base = reg["url"].split("/c/", 1)[0]
            self.assertEqual(
                build_probe_url(oob_base, pid, ".png"),
                f"http://{pid}.abc123.dnslog.cn/c/{pid}.png",
            )

            marked = prov.mark_dispatched(pid)
            self.assertGreater(marked["dispatched_at_ms"], 0)

            stamp = datetime.now(BEIJING).strftime("%Y-%m-%d %H:%M:%S")
            h.records.append([f"{pid}.abc123.dnslog.cn", "198.51.100.10", stamp])
            h.records.append(["unrelated.abc123.dnslog.cn", "1.2.3.4", stamp])

            events = prov.events(probe_id=pid)
            self.assertEqual(len(events), 1)
            ev = events[0]
            self.assertEqual(ev["protocol"], "dns")
            self.assertEqual(ev["probe_id"], pid)
            self.assertEqual(ev["query_name"], f"{pid}.abc123.dnslog.cn")
            self.assertEqual(ev["remote_ip"], "198.51.100.10")
            self.assertFalse(score_event(ev, "https://target.example.com").is_fake)
            # Repeated poll returns the same event (stable event_id, no duplicates).
            self.assertEqual(len(prov.events(probe_id=pid)), 1)
            self.assertEqual(prov.events(protocol="http"), [])
        finally:
            prov.close()


class WebhookSiteProviderTests(unittest.TestCase):
    def test_event_mapping_and_triage_score(self) -> None:
        h = _WebhookHarness()
        prov = WebhookSiteProvider(http=h.client)
        try:
            reg = prov.register_probe(
                endpoint="POST /api/x",
                carrier="direct_url",
                field="validateurl",
                profile=Profile(kind="text"),
            )
            pid = reg["id"]
            self.assertEqual(
                reg["url"],
                f"https://webhook.site/{_WebhookHarness.TOKEN}/c/{pid}",
            )
            prov.mark_dispatched(pid)

            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            h.requests.append(
                {
                    "uuid": "evt-1",
                    "created_at": stamp,
                    "method": "GET",
                    "url": f"https://webhook.site/{_WebhookHarness.TOKEN}/c/{pid}?ticket=t&service=s",
                    "ip": "203.0.113.20",
                    "user_agent": "Apache-HttpClient/4.5.5 (Java/1.8.0_121)",
                    "query": {"ticket": "t", "service": "s"},
                    "headers": {"user-agent": ["Apache-HttpClient/4.5.5 (Java/1.8.0_121)"], "host": ["webhook.site"]},
                    "content": "",
                }
            )
            events = prov.events(probe_id=pid)
            self.assertEqual(len(events), 1)
            ev = events[0]
            self.assertEqual(ev["protocol"], "http")
            self.assertEqual(ev["method"], "GET")
            self.assertEqual(ev["remote_ip"], "203.0.113.20")
            self.assertEqual(ev["query"], "ticket=t&service=s")
            self.assertIn(f"/c/{pid}", ev["path"])
            scored = score_event(ev, "https://target.example.com")
            self.assertFalse(scored.is_fake, scored.fake_reasons)
            self.assertEqual(prov.events(probe_id=pid), events)
        finally:
            prov.close()

    def test_forced_refresh_bypasses_poll_gate(self) -> None:
        h = _WebhookHarness()
        prov = WebhookSiteProvider(http=h.client)
        try:
            reg = prov.register_probe(profile=Profile(kind="text"))
            pid = reg["id"]
            stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            h.requests.append(
                {
                    "uuid": "evt-late",
                    "created_at": stamp,
                    "method": "GET",
                    "url": f"https://webhook.site/{_WebhookHarness.TOKEN}/c/{pid}",
                    "ip": "203.0.113.20",
                    "user_agent": "Apache-HttpClient/4.5.5 (Java/1.8.0_121)",
                    "query": {},
                    "headers": {},
                    "content": "",
                }
            )
            # Another worker's poll just closed the 1.5s poll gate while the shared
            # cache is still empty (parallel plans call events() within the same
            # second). The first empty result for this probe must force one fresh
            # poll instead of reporting a false no_callback.
            prov._last_poll = time.time()
            events = prov.events(probe_id=pid)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["probe_id"], pid)
            # Once events exist for the probe, normal gated reads keep working.
            prov._last_poll = time.time()
            self.assertEqual(prov.events(probe_id=pid), events)
        finally:
            prov.close()


def _cas_plan() -> CarrierPlan:
    return CarrierPlan(
        id="P001",
        endpoint_id="POST /api/sso/casLogin",
        title="POST /api/sso/casLogin · validateurl",
        reason="test plan",
        confidence=0.9,
        steps=[
            StepPlan(
                name="main",
                method="POST",
                path="/api/sso/casLogin",
                content_type="application/x-www-form-urlencoded",
                body={"validateurl": "https://example.com/"},
            )
        ],
        inject=InjectPoint(
            location="form", path="validateurl", carrier="direct_url", template="{url}"
        ),
        profile=Profile(kind="text"),
    )


class DnslogOrchestratorTests(unittest.TestCase):
    """Orchestrator must work with a public provider replacing the Go engine."""

    def test_orchestrator_with_dnslog_provider_reports_dns_only(self) -> None:
        h = _DnslogHarness()
        prov = DnslogProvider(http=h.client)

        class _SpyDeliverer:
            def deliver_one(self, req: dict[str, Any]) -> dict[str, Any]:
                pid = req["probe_id"]
                marked = prov.mark_dispatched(pid)
                stamp = datetime.now(BEIJING).strftime("%Y-%m-%d %H:%M:%S")
                h.records.append([f"{pid}.abc123.dnslog.cn", "198.51.100.10", stamp])
                return {
                    "index": 0,
                    "probe_id": pid,
                    "ok": True,
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "body": '{"state":201,"data":"account not found","success":false}',
                    "elapsed_ms": 5,
                    "dispatched_at_ms": marked["dispatched_at_ms"],
                }

        options = ScanOptions(
            base_url="https://target.example.com",
            callback_wait=0,
            redirect_check=False,
            quiet=True,
            workers=1,
        )
        try:
            report = Orchestrator(prov, None, deliverer=_SpyDeliverer()).execute(
                [_cas_plan()], options
            )
        finally:
            prov.close()
        finding = report.findings[0]
        self.assertEqual(finding.classification, "dns_only", finding.reason)
        self.assertEqual(len(finding.accepted_events), 1)
        self.assertEqual(finding.accepted_events[0].protocol, "dns")
        self.assertEqual(finding.severity, "low")


class ProviderFactoryTests(unittest.TestCase):
    def test_unknown_provider_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_public_oob_client("nope")


if __name__ == "__main__":
    unittest.main()
