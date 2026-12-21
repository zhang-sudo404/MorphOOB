"""Automatic nuclei CVE template library + fingerprint-driven selection.

Out-of-the-box behaviour: no user-supplied template path is required.  On a
public target MorphOOB lazily syncs a sparse checkout of the official
projectdiscovery/nuclei-templates repository (only ``http/cves``), indexes the
raw HTTP templates that use an interactsh/OAST canary, and picks a small set
whose metadata matches the target's page title / generator / product headers.
Selected templates become normal raw seed plans and are verified by our own
OOB engine, so nuclei matchers/extractors are not required.

Environment:
  MORPHOOB_TEMPLATE_DIR     override template checkout directory
  MORPHOOB_TEMPLATE_AUTOSYNC=0   disable automatic git sync
"""

from __future__ import annotations

import gzip
import ipaddress
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from .models import CarrierPlan
from .protocol_seeds import load_nuclei_seed_profiles, select_seed_plans

REPO_URL = "https://github.com/projectdiscovery/nuclei-templates.git"
DEFAULT_TEMPLATE_COMMIT = "b482b29b9d61db8d518dd7e1748b17308081b35c"
RAW_BASE_DEFAULT = f"https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/{DEFAULT_TEMPLATE_COMMIT}"
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
MAX_TEMPLATE_BYTES = 512 * 1024
SPARSE_PATHS = ["http/cves"]
_FULL_MARKER = ".morphoob-full"
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_RE = re.compile(
    r"<meta[^>]+(?:name|property)\s*=\s*['\"](?:generator|application-name|apple-mobile-web-app-title)['\"]"
    r"[^>]+content\s*=\s*['\"]([^'\"]+)['\"]",
    re.I,
)
_META_RE_REVERSED = re.compile(
    r"<meta[^>]+content\s*=\s*['\"]([^'\"]+)['\"][^>]+(?:name|property)\s*=\s*['\"]"
    r"(?:generator|application-name|apple-mobile-web-app-title)['\"]",
    re.I,
)
_CANARY_RE = re.compile(r"interactsh|oast[-_]?(?:url|protocol)", re.I)
_RAW_RE = re.compile(r"(?m)^\s*(?:-\s*)?raw:\s*$")
_ID_RE = re.compile(r"(?m)^id:\s*['\"]?([A-Za-z0-9_.-]+)")
_WORD_RE = re.compile(r"[a-z][a-z0-9_-]{3,}", re.I)
_SEVERITY_RE = re.compile(r"(?m)^\s*severity:\s*([A-Za-z]+)")
_NAME_RE = re.compile(r"(?m)^\s*name:\s*['\"]?([^\n'\"]+)")

_IGNORE_TOKENS = {
    "html", "http", "https", "login", "logout", "signin", "signout", "welcome", "error",
    "page", "home", "homepage", "index", "portal", "admin", "administrator", "dashboard",
    "console", "panel", "system", "server", "service", "services", "secure", "security",
    "connect", "connection", "network", "access", "client", "cloud", "cloudflare", "nginx",
    "apache", "microsoft", "google", "mozilla", "chrome", "safari", "edge", "windows",
    "linux", "application", "web", "site", "online", "platform", "management", "manager",
    "control", "center", "centre", "gateway", "proxy", "default", "general", "support",
    "help", "docs", "copyright", "rights", "reserved", "privacy", "policy", "terms",
    "search", "user", "users", "account", "accounts", "auth", "authentication",
    "authorization", "session", "ssrf", "xss", "rce", "cve", "vulnerability", "vulnerable",
    "scanner", "scan", "test", "bench", "benchmark", "poc", "exploit", "check", "version",
    "change", "password", "username", "email", "contact", "about", "api", "json", "xml",
    "javascript", "bootstrap", "jquery", "font", "style", "css", "image", "errorpage",
    "scripts", "script", "browser", "enabled", "disabled", "message", "please", "correct",
    "begin", "again", "note", "persist", "persists", "executing", "make", "sure", "sign",
    "script", "nbsp", "sameorigin",
}


def default_template_dir() -> Path:
    env = os.getenv("MORPHOOB_TEMPLATE_DIR", "").strip()
    if env:
        return Path(env).expanduser()
    root = Path(__file__).resolve().parents[3]
    if (root / "pyproject.toml").is_file():
        return root / "out" / "nuclei-templates"
    return Path.home() / ".morphoob" / "nuclei-templates"


def _is_public_target(base_url: str) -> bool:
    host = (urlsplit(base_url).hostname or "").strip().lower()
    if not host or host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast)
    except ValueError:
        return "." in host


def _has_library(directory: Path) -> bool:
    cves = directory / "http" / "cves"
    return cves.is_dir() and any(cves.rglob("*.yaml"))


def _is_full_library(directory: Path, *, explicit: bool) -> bool:
    if (directory / _FULL_MARKER).is_file():
        return True
    if explicit and _has_library(directory):
        return True
    cves = directory / "http" / "cves"
    if not cves.is_dir():
        return False
    # A previously synced/complete checkout without marker: 4.9k CVE files.
    try:
        return sum(1 for _ in cves.rglob("*.yaml")) >= 1000
    except Exception:
        return False


def bundled_index_path() -> Path:
    return Path(__file__).with_name("data") / "nuclei_ssrf_index.json.gz"


def load_bundled_template_index() -> list[dict[str, Any]]:
    p = bundled_index_path()
    if not p.is_file():
        return []
    try:
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return []
    entries = data.get("entries") if isinstance(data, dict) else data
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def fetch_template_file(
    rel_path: str,
    directory: Path,
    *,
    timeout: float = 20.0,
    raw_base: str | None = None,
) -> tuple[Path | None, str]:
    """Fetch one indexed template YAML on demand (no git / no full checkout)."""
    rel = str(rel_path).replace("\\", "/").lstrip("/")
    if (
        ".." in rel.split("/")
        or "\x00" in rel
        or not rel.startswith("http/cves/")
        or not rel.endswith(".yaml")
    ):
        return None, f"unsafe or unsupported template path: {rel_path!r}"
    root_resolved = directory.resolve()
    dest = (directory / rel).resolve()
    try:
        dest.relative_to(root_resolved)
    except ValueError:
        return None, f"template destination escapes cache directory: {rel_path!r}"
    if dest.is_file() and dest.stat().st_size > 0:
        return dest, ""
    if raw_base:
        base = raw_base.rstrip("/")
    elif os.getenv("MORPHOOB_TEMPLATE_RAW_BASE", "").strip():
        base = os.getenv("MORPHOOB_TEMPLATE_RAW_BASE", "").strip().rstrip("/")
    else:
        ref = os.getenv("MORPHOOB_TEMPLATE_REF", "").strip() or DEFAULT_TEMPLATE_COMMIT
        if not _SAFE_REF_RE.match(ref) or ".." in ref:
            return None, f"invalid MORPHOOB_TEMPLATE_REF: {ref!r}"
        base = f"https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/{ref}"
    if urlsplit(base).scheme.lower() not in {"http", "https"}:
        return None, f"unsupported template raw base scheme: {base!r}"
    url = f"{base}/{rel}"
    try:
        resp = httpx.get(
            url,
            timeout=httpx.Timeout(timeout, connect=min(timeout, 10.0)),
            follow_redirects=True,
            trust_env=False,
        )
        resp.raise_for_status()
        if not resp.content or len(resp.content) > MAX_TEMPLATE_BYTES or b"\x00" in resp.content:
            return None, f"template download unexpected size/content: {len(resp.content)} bytes"
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(resp.content)
        tmp.replace(dest)
        return dest, ""
    except Exception as exc:
        return None, f"template download failed {rel}: {type(exc).__name__}: {exc}"


def ensure_template_library(
    directory: str | Path | None = None,
    *,
    auto: bool = True,
    progress: Callable[[str], None] | None = None,
    timeout: int = 240,
) -> tuple[Path | None, list[str]]:
    """Return a usable template checkout, lazily cloning a sparse http/cves tree."""
    d = Path(directory).expanduser() if directory else default_template_dir()
    if _has_library(d):
        return d, []
    if not auto or os.getenv("MORPHOOB_TEMPLATE_AUTOSYNC", "1").strip().lower() in {"0", "false", "no"}:
        return None, [f"nuclei 模板库目录为空：{d}（设置 --template-dir 或允许自动同步）"]
    if not shutil.which("git"):
        return None, ["自动同步 nuclei 模板需要 git；当前 PATH 中未找到 git"]
    parent = d.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp = parent / f"{d.name}.sync-{os.getpid()}"
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    if progress:
        try:
            progress(f"[templates] syncing nuclei-templates sparse {','.join(SPARSE_PATHS)} -> {d}")
        except Exception:
            pass
    try:
        r1 = subprocess.run(
            ["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse", REPO_URL, str(tmp)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if r1.returncode != 0:
            return None, [f"nuclei 模板自动同步失败（git clone）：{(r1.stderr or r1.stdout).strip()[-300:]}"]
        r2 = subprocess.run(
            ["git", "sparse-checkout", "set", *SPARSE_PATHS],
            cwd=str(tmp),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if r2.returncode != 0 or not _has_library(tmp):
            return None, [f"nuclei 模板自动同步失败（sparse-checkout）：{(r2.stderr or r2.stdout).strip()[-300:]}"]
        # Pin fallback sparse clone to the reviewed commit when reachable.
        pin_ref = os.getenv("MORPHOOB_TEMPLATE_REF", "").strip() or DEFAULT_TEMPLATE_COMMIT
        if _SAFE_REF_RE.match(pin_ref) and ".." not in pin_ref:
            subprocess.run(
                ["git", "fetch", "--depth", "1", "origin", pin_ref],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            subprocess.run(
                ["git", "checkout", "--detach", "FETCH_HEAD"],
                cwd=str(tmp),
                capture_output=True,
                text=True,
                timeout=60,
            )
        if d.exists():
            shutil.rmtree(d, ignore_errors=True)
        tmp.rename(d)
        try:
            (d / _FULL_MARKER).write_text("nuclei-templates sparse http/cves\n", encoding="utf-8")
        except Exception:
            pass
        return d, []
    except subprocess.TimeoutExpired:
        return None, [f"nuclei 模板自动同步超时（{timeout}s）"]
    except Exception as exc:
        return None, [f"nuclei 模板自动同步异常：{type(exc).__name__}: {exc}"]
    finally:
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)


def _tokenize(text: str) -> set[str]:
    return {
        w.lower()
        for w in _WORD_RE.findall(text or "")
        if w.lower() not in _IGNORE_TOKENS and len(w) >= 4
    }


_META_DESC_RE = re.compile(
    r"<meta[^>]+(?:name|property)\s*=\s*['\"](?:description|keywords)['\"][^>]+content\s*=\s*['\"]([^'\"]+)['\"]",
    re.I,
)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")


def target_token_weights(title: str, headers_text: str, html: str) -> dict[str, int]:
    """Weighted product tokens: title > generator/header > body hints."""
    weights: dict[str, int] = {}

    def add(text: str, weight: int) -> None:
        for tok in _tokenize(text):
            if weight > weights.get(tok, 0):
                weights[tok] = weight

    add(title, 4)
    generator = " ".join(_META_RE.findall(html or "")) + " " + " ".join(_META_RE_REVERSED.findall(html or ""))
    add(generator, 3)
    # Product-bearing response headers (Server/X-Powered-By/X-* / auth realms).
    for line in (headers_text or "").splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        if kl in {
            "server",
            "x-powered-by",
            "x-generator",
            "x-application-context",
            "via",
            "x-aspnet-version",
            "www-authenticate",
        }:
            add(v, 2)
    add(" ".join(_META_DESC_RE.findall(html or "")), 1)
    # Visible-ish body text: helps when the title is generic ("Login"), but has
    # lower weight than title/header signals and generic words are filtered.
    body = _SCRIPT_STYLE_RE.sub(" ", html or "")
    body = _TAG_RE.sub(" ", body)
    add(body[:200_000], 1)
    return weights


def target_tokens(title: str, headers_text: str, html: str) -> set[str]:
    """Extract product-ish tokens for safe template selection (not generic HTML words)."""
    return set(target_token_weights(title, headers_text, html).keys())


def _template_info(text: str) -> tuple[str, str, str]:
    id_m = _ID_RE.search(text)
    name_m = _NAME_RE.search(text)
    sev_m = _SEVERITY_RE.search(text)
    tid = id_m.group(1) if id_m else ""
    name = name_m.group(1).strip() if name_m else tid
    sev = sev_m.group(1).lower() if sev_m else "info"
    return tid, name, sev


def index_supported_templates(root: Path) -> list[dict[str, Any]]:
    """Lightweight scan of http/cves for raw+interactsh templates (no full YAML parse)."""
    entries: list[dict[str, Any]] = []
    base = root / "http" / "cves"
    for path in base.rglob("*.yaml"):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if not _CANARY_RE.search(text) or not _RAW_RE.search(text):
            continue
        tid, name, sev = _template_info(text)
        # Keep the info block (or first 4KB) as the searchable fingerprint text.
        info_idx = text.find("info:")
        http_idx = text.find("\nhttp:")
        if info_idx >= 0:
            info_text = text[info_idx:http_idx if http_idx > info_idx else info_idx + 4000]
        else:
            info_text = text[:4000]
        entries.append(
            {
                "path": str(path),
                "id": tid or path.stem,
                "name": name,
                "severity": sev,
                "text": (tid + " " + name + " " + info_text).lower(),
            }
        )
    return entries


def filter_strong_matches(
    entries: list[dict[str, Any]], weights: dict[str, int]
) -> list[dict[str, Any]]:
    """If title/generator/header tokens match anything, ignore low-signal body-only hits."""
    strong = {tok for tok, weight in weights.items() if weight >= 2}
    if not strong:
        return entries
    matched = [
        entry
        for entry in entries
        if any(tok in str(entry.get("text", "")) for tok in strong)
    ]
    return matched or entries


def select_templates(
    entries: list[dict[str, Any]], tokens: set[str] | dict[str, int], *, limit: int = 12
) -> list[dict[str, Any]]:
    if not tokens:
        return []
    weights = {t: 1 for t in tokens} if isinstance(tokens, set) else dict(tokens)
    scored: list[tuple[int, str, dict[str, Any]]] = []
    for entry in entries:
        text = entry.get("text", "")
        name_text = (str(entry.get("id", "")) + " " + str(entry.get("name", ""))).lower()
        score = 0
        matched = 0
        for tok, weight in weights.items():
            if tok and tok in text:
                matched += 1
                score += weight
                if tok in name_text:
                    score += 2 * weight
        if not matched:
            continue
        scored.append((score, str(entry.get("id", "")), entry))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [item[2] for item in scored[: max(1, limit)]]


def _fingerprint_fetch(
    base_url: str,
    *,
    headers: dict[str, str] | None,
    timeout: float,
    insecure_tls: bool,
    trust_env: bool,
) -> tuple[str, str, str] | None:
    try:
        with httpx.Client(
            timeout=httpx.Timeout(timeout, connect=min(timeout, 8.0)),
            verify=not insecure_tls,
            follow_redirects=True,
            trust_env=trust_env,
            headers=headers or {},
        ) as client:
            resp = client.get(base_url.rstrip("/") + "/")
            html = resp.text or ""
            headers_text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
            m = _TITLE_RE.search(html)
            title = re.sub(r"\s+", " ", m.group(1)).strip() if m else ""
            return title, headers_text, html
    except Exception:
        return None


def discover_auto_template_plans(
    base_url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 12.0,
    insecure_tls: bool = False,
    trust_env: bool = False,
    limit: int = 12,
    directory: str | Path | None = None,
    auto_sync: bool = True,
    progress: Callable[[str], None] | None = None,
) -> tuple[list[CarrierPlan], list[str], dict[str, Any]]:
    """Fingerprint target -> auto-sync library -> select templates -> raw seed plans."""
    warnings: list[str] = []
    fp = _fingerprint_fetch(
        base_url, headers=headers, timeout=timeout, insecure_tls=insecure_tls, trust_env=trust_env
    )
    if fp is None:
        return [], [f"auto-template fingerprint fetch failed: {base_url}"], {"selected": []}
    title, headers_text, html = fp
    weights = target_token_weights(title, headers_text, html)
    tokens = set(weights.keys())
    if not tokens:
        return [], [], {"title": title, "tokens": [], "selected": []}
    d = Path(directory).expanduser() if directory else default_template_dir()
    public = _is_public_target(base_url)
    # Public targets get automatic sync/selection out of the box. Local/private
    # targets stay quiet unless the user explicitly points at a template
    # directory (labs can opt in without polluting deterministic local tests).
    if not public and directory is None:
        return [], [], {
            "title": title,
            "tokens": sorted(tokens),
            "selected": [],
            "library": str(d),
            "skipped": "private target; pass --template-dir to enable auto templates",
        }
    if not public and not _has_library(d):
        return [], [], {"title": title, "tokens": sorted(tokens), "selected": [], "library": str(d)}
    explicit_dir = directory is not None
    mode = ""
    entries: list[dict[str, Any]] = []
    source_entries: list[dict[str, Any]] = []
    if _is_full_library(d, explicit=explicit_dir):
        # Full local checkout (from --template-dir or a prior sync): use live index.
        root = d
        entries = index_supported_templates(root)
        mode = "local-library"
    else:
        # Out-of-the-box path: no git and no full clone. Use the bundled snapshot
        # index, then download only the selected template YAML files on demand.
        bundled = load_bundled_template_index()
        if bundled:
            entries = bundled
            mode = "bundled-index+fetch"
        else:
            root, sync_warnings = ensure_template_library(
                d, auto=bool(auto_sync and public), progress=progress
            )
            warnings.extend(sync_warnings)
            if root is None:
                return [], warnings, {"title": title, "tokens": sorted(tokens), "selected": []}
            entries = index_supported_templates(root)
            mode = "local-library"
    selected = select_templates(filter_strong_matches(entries, weights), weights, limit=limit)
    plans: list[CarrierPlan] = []
    autosync_on = os.getenv("MORPHOOB_TEMPLATE_AUTOSYNC", "1").strip().lower() not in {"0", "false", "no"}
    for entry in selected:
        entry_path = Path(entry.get("path", ""))
        if mode == "bundled-index+fetch":
            if not (auto_sync and autosync_on):
                warnings.append(f"自动模板拉取已关闭，跳过 {entry.get('id')}")
                continue
            fetched, fetch_warn = fetch_template_file(entry["path"], d)
            if fetched is None:
                warnings.append(fetch_warn)
                continue
            entry_path = fetched
        profiles, tpl_warnings = load_nuclei_seed_profiles(entry_path)
        warnings.extend(tpl_warnings)
        tpl_plans, sel_warnings, _ = select_seed_plans(
            profiles,
            base_url=base_url,
            title=title,
            headers_text=headers_text,
            body=html,
        )
        warnings.extend(sel_warnings)
        for plan in tpl_plans:
            plan.title = f"[auto] {plan.title}"
            plan.reason = f"自动模板选择（目标指纹）：{entry['id']}；" + plan.reason
            plans.append(plan)
    if progress:
        try:
            progress(
                f"[templates] mode={mode} title={title[:50]!r} tokens={sorted(tokens)} "
                f"library_templates={len(entries)} selected={[e['id'] for e in selected]} plans={len(plans)}"
            )
        except Exception:
            pass
    return plans, warnings, {
        "title": title,
        "tokens": sorted(tokens),
        "library": str(d),
        "mode": mode,
        "selected": [e["id"] for e in selected],
        "plans": len(plans),
    }
