"""Client for the Go OOB engine and helpers to spawn it as a managed process."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from .models import Profile, apply_url_suffix


class EngineError(RuntimeError):
    """Raised when the Go control API returns an error or is unreachable."""


class EngineUnavailableError(EngineError):
    """Raised when the control API cannot be reached at the transport layer.

    Unlike an HTTP 4xx from a live engine, this means the morphoobd process (or
    a remote engine) is gone/unreachable; continuing to spend LLM turns is
    pointless and any callback verdict would be based on incomplete evidence.
    """


def repo_root() -> Path | None:
    here = Path(__file__).resolve()
    try:
        candidate = here.parents[3]
    except IndexError:
        candidate = None
    if candidate and (candidate / "go-core").is_dir():
        return candidate
    cwd = Path.cwd()
    if (cwd / "go-core").is_dir():
        return cwd
    return None


def find_engine_binary(explicit: str | Path | None = None) -> Path:
    exe = "morphoobd.exe" if os.name == "nt" else "morphoobd"
    candidates: list[Path] = []
    if explicit:
        p = Path(explicit)
        candidates.append(p)
        if p.is_dir():
            candidates.append(p / exe)
    env_bin = os.getenv("MORPHOOB_ENGINE_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    root = repo_root()
    if root is not None:
        candidates.append(root / "go-core" / "bin" / exe)
    candidates.append(Path.cwd() / "go-core" / "bin" / exe)
    for c in candidates:
        try:
            if c.is_file():
                return c.resolve()
        except OSError:
            continue
    raise FileNotFoundError(
        "morphoobd binary not found. Build it first (scripts/build.ps1) "
        "or set MORPHOOB_ENGINE_BIN to the executable path."
    )


def build_probe_url(
    oob_base: str, probe_id: str, suffix: str = "", redirect: bool = False
) -> str:
    clean = apply_url_suffix(suffix)
    route = "r" if redirect else "c"
    return f"{oob_base.rstrip('/')}/{route}/{probe_id}{clean}"


class EngineClient:
    """Synchronous HTTP client for morphoobd's loopback control API."""

    supports_morph: bool = True
    supports_redirect: bool = True
    supports_custom_body: bool = True

    def __init__(self, control_url: str, timeout: float = 30.0):
        self.control_url = control_url.rstrip("/")
        self._http = httpx.Client(
            base_url=self.control_url,
            timeout=httpx.Timeout(timeout, connect=5.0),
            trust_env=False,
        )

    def close(self) -> None:
        self._http.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            resp = self._http.request(method, path, json=json_body, params=params)
        except httpx.TransportError as exc:
            raise EngineUnavailableError(f"{method} {path} failed: {exc}") from exc
        except httpx.HTTPError as exc:
            raise EngineError(f"{method} {path} failed: {exc}") from exc
        if resp.status_code >= 400:
            message = resp.text
            try:
                data = resp.json()
                message = data.get("error", message)
            except ValueError:
                pass
            raise EngineError(f"{method} {path} -> HTTP {resp.status_code}: {message}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise EngineError(f"{method} {path} returned non-JSON body") from exc
        if not isinstance(data, dict):
            raise EngineError(f"{method} {path} returned unexpected JSON shape")
        return data

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/healthz")

    def register_probe(
        self,
        *,
        endpoint: str = "",
        carrier: str = "",
        field: str = "",
        profile: Profile | dict[str, Any] | None = None,
        probe_id: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(profile, Profile):
            prof = profile.public_dict()
        elif isinstance(profile, dict):
            prof = {k: v for k, v in profile.items() if v is not None}
        else:
            prof = {"kind": "text"}
        payload: dict[str, Any] = {"profile": prof}
        if probe_id:
            payload["id"] = probe_id
        if endpoint:
            payload["endpoint"] = endpoint
        if carrier:
            payload["carrier"] = carrier
        if field:
            payload["field"] = field
        return self._request("POST", "/api/probes", json_body=payload)

    def list_probes(self) -> list[dict[str, Any]]:
        return list(self._request("GET", "/api/probes").get("probes", []))

    def get_probe(self, probe_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/probes/{probe_id}")

    def morph_probe(
        self, probe_id: str, profile: Profile | dict[str, Any]
    ) -> dict[str, Any]:
        if isinstance(profile, Profile):
            prof = profile.public_dict()
        else:
            prof = {k: v for k, v in profile.items() if v is not None}
        return self._request(
            "PATCH", f"/api/probes/{probe_id}", json_body={"profile": prof}
        )

    def mark_dispatched(self, probe_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/probes/{probe_id}/dispatched")

    def deliver(
        self, requests: list[dict[str, Any]], concurrency: int = 4
    ) -> list[dict[str, Any]]:
        data = self._request(
            "POST",
            "/api/deliver",
            json_body={"requests": requests, "concurrency": concurrency},
        )
        results = data.get("results", [])
        if not isinstance(results, list):
            raise EngineError("deliver returned unexpected results shape")
        return results

    def deliver_one(self, request: dict[str, Any]) -> dict[str, Any]:
        results = self.deliver([request], concurrency=1)
        if not results:
            raise EngineError("deliver returned no results")
        return results[0]

    def events(
        self,
        probe_id: str | None = None,
        protocol: str | None = None,
        since_ms: int | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if probe_id:
            params["probe_id"] = probe_id
        if protocol:
            params["protocol"] = protocol
        if since_ms:
            params["since_ms"] = since_ms
        data = self._request("GET", "/api/events", params=params)
        return list(data.get("events", []))

    def state(self) -> dict[str, Any]:
        return self._request("GET", "/api/state")


class LocalDeliverer:
    """Send target HTTP(S) requests from this process instead of the Go engine.

    Use this when the OOB engine runs on a remote host (``--engine-url`` over an
    SSH tunnel) whose egress cannot reach the target (geo-blocked or
    split-horizon assets). Probe registration, response morphing and callback
    telemetry still go to the engine; only the outbound request to the target is
    issued from the local network stack.

    Semantics mirror ``go-core/internal/oob/deliver.go``: http/https only, no
    redirect following, 256 KiB body cap, timeout clamped to [500, 30000] ms,
    environment proxies ignored, ``Host`` header honoured.
    """

    MAX_BODY_BYTES = 256 * 1024
    MIN_TIMEOUT_MS = 500
    DEFAULT_TIMEOUT_MS = 8000
    MAX_TIMEOUT_MS = 30000
    MAX_CONCURRENCY = 16

    def __init__(self, engine: "EngineClient | None" = None, *, trust_env: bool = False):
        self.engine = engine
        self.trust_env = bool(trust_env)
        self._clients: dict[bool, httpx.Client] = {}
        self._clients_lock = threading.Lock()

    def close(self) -> None:
        with self._clients_lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for client in clients:
            try:
                client.close()
            except Exception:
                pass

    def _client(self, insecure_tls: bool) -> httpx.Client:
        key = bool(insecure_tls)
        # Concurrent batch delivery calls _deliver() from several worker threads:
        # create each client under a lock so two threads cannot both build (and
        # leak) a client for the same key.
        with self._clients_lock:
            client = self._clients.get(key)
            if client is None:
                client = httpx.Client(
                    verify=not key,
                    follow_redirects=False,
                    trust_env=self.trust_env,
                    timeout=httpx.Timeout(self.DEFAULT_TIMEOUT_MS / 1000.0, connect=5.0),
                    limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
                )
                self._clients[key] = client
            return client

    @classmethod
    def _clamp_timeout_ms(cls, raw: Any) -> int:
        try:
            value = int(raw or 0)
        except (TypeError, ValueError):
            value = 0
        if value <= 0:
            value = cls.DEFAULT_TIMEOUT_MS
        return max(cls.MIN_TIMEOUT_MS, min(cls.MAX_TIMEOUT_MS, value))

    def deliver_one(self, request: dict[str, Any]) -> dict[str, Any]:
        return self._deliver(0, request)

    def deliver(
        self, requests: list[dict[str, Any]], concurrency: int = 4
    ) -> list[dict[str, Any]]:
        if not requests:
            raise ValueError("requests must not be empty")
        workers = max(1, min(int(concurrency or 4), self.MAX_CONCURRENCY))
        results: list[dict[str, Any]] = [{} for _ in requests]
        if workers == 1 or len(requests) == 1:
            for i, spec in enumerate(requests):
                results[i] = self._deliver(i, spec)
            return results
        with ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="morphoob-local"
        ) as pool:
            futures = {
                pool.submit(self._deliver, i, spec): i
                for i, spec in enumerate(requests)
            }
            for fut in as_completed(futures):
                results[futures[fut]] = fut.result()
        return results

    def _deliver(self, index: int, spec: dict[str, Any]) -> dict[str, Any]:
        probe_id = str(spec.get("probe_id") or "")
        res: dict[str, Any] = {
            "index": index,
            "probe_id": probe_id,
            "ok": False,
            "status": 0,
            "headers": {},
            "body": "",
            "elapsed_ms": 0,
            "dispatched_at_ms": 0,
        }
        raw_url = str(spec.get("url") or "").strip()
        try:
            parsed = urlsplit(raw_url)
        except ValueError as exc:
            res["error"] = f"invalid url: {exc}"
            return res
        if parsed.scheme.lower() not in {"http", "https"}:
            res["error"] = (
                f"unsupported url scheme {parsed.scheme!r} (http/https only)"
            )
            return res
        if not parsed.netloc:
            res["error"] = "url has no host"
            return res

        method = str(spec.get("method") or "").strip().upper() or "GET"
        timeout_ms = self._clamp_timeout_ms(spec.get("timeout_ms"))
        raw_headers = spec.get("headers") or {}
        headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                if key is not None:
                    headers[str(key)] = str(value)
        body = spec.get("body")
        if body is None:
            body_bytes = b""
        elif isinstance(body, bytes):
            body_bytes = body
        else:
            body_bytes = str(body).encode("utf-8")

        if probe_id and self.engine is not None:
            try:
                marked = self.engine.mark_dispatched(probe_id) or {}
                res["dispatched_at_ms"] = int(marked.get("dispatched_at_ms") or 0)
            except Exception:
                res["dispatched_at_ms"] = 0

        client = self._client(bool(spec.get("insecure_tls")))
        timeout_s = timeout_ms / 1000.0
        started = time.perf_counter()
        try:
            with client.stream(
                method,
                raw_url,
                headers=headers,
                content=body_bytes or None,
                timeout=httpx.Timeout(timeout_s, connect=min(5.0, timeout_s)),
            ) as resp:
                res["status"] = resp.status_code
                out_headers: dict[str, str] = {}
                for key, value in resp.headers.multi_items():
                    out_headers[key] = (
                        f"{out_headers[key]}, {value}" if key in out_headers else value
                    )
                res["headers"] = out_headers
                raw = bytearray()
                for chunk in resp.iter_bytes():
                    raw.extend(chunk)
                    if len(raw) > self.MAX_BODY_BYTES:
                        break
            if len(raw) > self.MAX_BODY_BYTES:
                raw = raw[: self.MAX_BODY_BYTES]
                res["body_truncated"] = True
            res["body"] = bytes(raw).decode("utf-8", "replace")
            res["ok"] = True
        except Exception as exc:  # surfaced like the Go deliverer's per-request error
            res["ok"] = False
            res["error"] = f"{method.title()} {raw_url!r}: {exc}"
        finally:
            res["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
        return res


def _pump_first_line(proc: subprocess.Popen[str], q: "queue.Queue[tuple[str, str]]") -> None:
    try:
        line = proc.stdout.readline() if proc.stdout is not None else ""
        q.put(("line", line))
    except Exception as exc:  # pragma: no cover - defensive
        q.put(("error", str(exc)))


class ManagedEngine:
    """Starts morphoobd with ephemeral ports and stops it on exit."""

    def __init__(
        self,
        binary: str | Path | None = None,
        *,
        http_listen: str = "127.0.0.1:0",
        dns_listen: str = "127.0.0.1:0",
        control_listen: str = "127.0.0.1:0",
        advertise: str = "",
        dns_answer: str = "127.0.0.1",
        log_path: str | Path | None = None,
    ):
        self.binary = binary
        self.http_listen = http_listen
        self.dns_listen = dns_listen
        self.control_listen = control_listen
        self.advertise = advertise
        self.dns_answer = dns_answer
        self.log_path = Path(log_path) if log_path else self._default_log_path()
        self.process: subprocess.Popen[str] | None = None
        self.client: EngineClient | None = None
        self.ready: dict[str, Any] = {}
        self._log_file = None

    @staticmethod
    def _default_log_path() -> Path:
        env_dir = os.getenv("MORPHOOB_LOG_DIR", "").strip()
        if env_dir:
            out = Path(env_dir)
        else:
            root = repo_root()
            out = (root / "out") if root is not None else (Path(tempfile.gettempdir()) / "morphoob")
        out.mkdir(parents=True, exist_ok=True)
        return out / f"morphoobd-{os.getpid()}-{uuid.uuid4().hex[:6]}.log"

    @property
    def base_url(self) -> str:
        return str(self.ready.get("base_url", ""))

    def start(self, timeout: float = 15.0) -> EngineClient:
        if self.process is not None and self.process.poll() is None and self.client:
            return self.client
        binary = find_engine_binary(self.binary)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_file = open(self.log_path, "a", encoding="utf-8")
        cmd = [
            str(binary),
            "--http-listen",
            self.http_listen,
            "--dns-listen",
            self.dns_listen,
            "--control-listen",
            self.control_listen,
            "--dns-answer",
            self.dns_answer,
        ]
        if self.advertise:
            cmd += ["--advertise", self.advertise]
        try:
            # Isolate morphoobd from the scanner's console signal group. Without
            # this, one Ctrl+C (or a terminal "stop" button delivering
            # CTRL_C_EVENT) kills the engine together with the Python process;
            # Python's ThreadPoolExecutor then waits for worker agents that keep
            # burning LLM turns against a dead control API. On POSIX a new
            # session gives the same isolation from the terminal's SIGINT.
            popen_flags: dict[str, Any] = {}
            if os.name == "nt":
                popen_flags["creationflags"] = getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200
                )
            else:
                popen_flags["start_new_session"] = True
            self.process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=self._log_file,
                text=True,
                encoding="utf-8",
                errors="replace",
                cwd=str(binary.parent),
                **popen_flags,
            )
        except Exception:
            if self._log_file is not None:
                try:
                    self._log_file.close()
                finally:
                    self._log_file = None
            raise
        q: "queue.Queue[tuple[str, str]]" = queue.Queue()
        threading.Thread(
            target=_pump_first_line, args=(self.process, q), daemon=True
        ).start()
        try:
            kind, payload = q.get(timeout=timeout)
        except queue.Empty as exc:
            self.stop()
            raise EngineError(
                f"morphoobd did not become ready within {timeout}s (log: {self.log_path})"
            ) from exc
        if kind != "line" or not payload.strip():
            detail = self._log_tail()
            self.stop()
            raise EngineError(
                f"morphoobd exited before reporting ready. {detail} (log: {self.log_path})"
            )
        try:
            ready = json.loads(payload)
        except json.JSONDecodeError as exc:
            self.stop()
            raise EngineError(f"unexpected ready line from morphoobd: {payload!r}") from exc
        self.ready = ready
        control = str(ready.get("control_listen", ""))
        if not control:
            self.stop()
            raise EngineError("morphoobd ready line is missing control_listen")
        client = EngineClient(f"http://{control}")
        try:
            client.health()
        except EngineError:
            client.close()
            self.stop()
            raise
        self.client = client
        return client

    def _log_tail(self, limit: int = 2000) -> str:
        try:
            data = self.log_path.read_text(encoding="utf-8", errors="replace")
            return data[-limit:].strip()
        except OSError:
            return ""

    def stop(self) -> None:
        proc = self.process
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        if proc is not None and proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if self.client is not None:
            self.client.close()
            self.client = None
        if self._log_file is not None:
            try:
                self._log_file.close()
            finally:
                self._log_file = None
        try:
            if self.log_path.is_file() and self.log_path.stat().st_size == 0:
                self.log_path.unlink()
        except OSError:
            pass

    def __enter__(self) -> EngineClient:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def wait_until_engine_ready(control_url: str, timeout: float = 10.0) -> EngineClient:
    """Connect to an already-running engine with a short readiness retry loop."""
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        client = EngineClient(control_url)
        try:
            client.health()
            return client
        except EngineError as exc:
            last_error = exc
            client.close()
            time.sleep(0.2)
    raise EngineError(f"engine at {control_url} not ready: {last_error}")
