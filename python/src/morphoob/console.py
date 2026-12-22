"""Zero-dependency subfinder-style terminal output, banner, and verbosity control.

Design goals:
- Pure Python stdlib only (no rich/colorama dependency).
- Safe across Windows CMD, PowerShell 5.1, Windows Terminal, Linux, and macOS:
  enables VT processing via ctypes on Win32, degrades to plain ASCII when
  non-TTY, ``NO_COLOR`` is set, ``--no-color`` is passed, or VT is unavailable.
- Pure ASCII banner, tags, and dividers so CP936/GBK consoles never garble.
- Clean stream separation: banner, progress, warnings, and summary go to stderr;
  machine-readable JSON and positive result lines go to stdout.
"""

from __future__ import annotations

import os
import re
import sys
import threading
from typing import Any, TextIO

SILENT = 0
NORMAL = 1
VERBOSE = 2
DEBUG = 3

VERBOSITY_NAMES: dict[int, str] = {
    SILENT: "silent",
    NORMAL: "normal",
    VERBOSE: "verbose",
    DEBUG: "debug",
}

BANNER_LINES: tuple[str, ...] = (
    r"    __  ___                 __    ____  ____  ____",
    r"   /  |/  /___  _________  / /_  / __ \/ __ \/ __ )",
    r"  / /|_/ / __ \/ ___/ __ \/ __ \/ / / / / / / __  |",
    r" / /  / / /_/ / /  / /_/ / / / / /_/ / /_/ / /_/ /",
    r"/_/  /_/\____/_/  / .___/_/ /_/\____/\____/_____/",
    r"                 /_/",
)

# Bright ANSI codes chosen for legibility on both classic CMD black (#0C0C0C)
# and Windows PowerShell 5.1 blue (#012456) backgrounds.
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
CYAN = "\x1b[96m"
GREEN = "\x1b[92m"
YELLOW = "\x1b[93m"
RED = "\x1b[91m"
MAGENTA = "\x1b[95m"
BLUE = "\x1b[94m"
GRAY = "\x1b[90m"
BOLD_RED = "\x1b[1;91m"
BOLD_YELLOW = "\x1b[1;93m"
BOLD_CYAN = "\x1b[1;96m"
BOLD_GREEN = "\x1b[1;92m"
BOLD_MAGENTA = "\x1b[1;95m"
BOLD_BLUE = "\x1b[1;94m"
BOLD_WHITE = "\x1b[1;97m"

_POSITIVE_CLASSIFICATIONS = frozenset(
    {"full_read", "redirect_following", "blind_http", "dns_only"}
)

_PLAN_RESULT_RE = re.compile(
    r"^\[(?P<pid>[^\]]+)\]\s*=>\s*(?P<cls>[a-z_]+)\s*\((?P<sev>[a-z]+)\)\s*(?P<rest>.*)$"
)
_PLAN_PREFIX_RE = re.compile(r"^\[(?P<pid>(?:W\d+)?P\d+)\]\s*(?P<rest>.*)$")
_AGENT_STEP_RE = re.compile(
    r"^agent#(?P<turn>\d+)\s+(?P<tool>\S+)\s+ok=(?P<ok>True|False):?\s*(?P<thought>.*)$"
)
_TAG_PREFIX_RE = re.compile(r"^\[(?P<tag>[a-z_]+)\]\s*(?P<rest>.*)$")

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_STD_OUTPUT_HANDLE = -11
_STD_ERROR_HANDLE = -12
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004


def strip_ansi(text: str) -> str:
    """Remove ANSI SGR escape sequences from text."""
    return _ANSI_RE.sub("", text)


def enable_windows_vt(stream: TextIO) -> bool:
    """Best-effort enable ANSI virtual terminal processing on Windows consoles."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        from ctypes import wintypes

        if stream is sys.stderr:
            std_id = _STD_ERROR_HANDLE
        elif stream is sys.stdout:
            std_id = _STD_OUTPUT_HANDLE
        else:
            return False

        kernel32 = ctypes.windll.kernel32
        kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
        kernel32.GetStdHandle.restype = wintypes.HANDLE
        kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetConsoleMode.restype = wintypes.BOOL
        kernel32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.SetConsoleMode.restype = wintypes.BOOL

        handle = kernel32.GetStdHandle(wintypes.DWORD(std_id & 0xFFFFFFFF))
        invalid = ctypes.c_void_p(-1).value
        if not handle or handle == invalid:
            return False
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & _ENABLE_VIRTUAL_TERMINAL_PROCESSING:
            return True
        return bool(
            kernel32.SetConsoleMode(
                handle, wintypes.DWORD(mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING)
            )
        )
    except Exception:
        return False


def should_use_color(
    stream: TextIO, *, no_color: bool = False, force_color: bool = False
) -> bool:
    """Decide whether ANSI colors should be emitted on the given stream."""
    if no_color or os.environ.get("NO_COLOR", ""):
        return False
    if force_color:
        return True
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    try:
        if not stream.isatty():
            return False
    except Exception:
        return False
    if sys.platform == "win32":
        if enable_windows_vt(stream):
            return True
        return bool(
            os.environ.get("WT_SESSION")
            or os.environ.get("TERM_PROGRAM")
            or os.environ.get("ANSICON")
            or os.environ.get("ConEmuANSI", "").upper() == "ON"
        )
    return True


def env_debug_enabled() -> bool:
    return os.environ.get("MORPHOOB_DEBUG", "").strip().lower() in {"1", "true", "yes"}


def format_ms(value_ms: int | float) -> str:
    """Format milliseconds concisely (e.g. 42ms, 1.72s)."""
    ms = int(round(value_ms))
    if ms < 1000:
        return f"{ms}ms"
    return f"{ms / 1000.0:.2f}s"


def _severity_label_and_style(severity: str) -> tuple[str, str]:
    sev = (severity or "info").lower()
    if sev == "high":
        return "HIGH", BOLD_RED
    if sev == "medium":
        return "MED", BOLD_YELLOW
    if sev == "low":
        return "LOW", CYAN
    return "INFO", GRAY


def _safe_write(stream: TextIO, text: str) -> None:
    """Write text safely even if a Windows legacy code page cannot encode a char."""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        enc = getattr(stream, "encoding", None) or "utf-8"
        stream.write(text.encode(enc, errors="replace").decode(enc, errors="replace"))
    try:
        stream.flush()
    except Exception:
        pass


class Console:
    """Thread-safe, subfinder-style CLI console writer."""

    def __init__(
        self,
        *,
        verbosity: int = NORMAL,
        no_color: bool = False,
        show_banner: bool = True,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        force_color: bool = False,
    ) -> None:
        self.verbosity = max(SILENT, min(DEBUG, int(verbosity)))
        self.no_color = bool(no_color)
        self.show_banner = bool(show_banner)
        self.stdout: TextIO = sys.stdout if stdout is None else stdout
        self.stderr: TextIO = sys.stderr if stderr is None else stderr
        self.stderr_color = should_use_color(
            self.stderr, no_color=self.no_color, force_color=force_color
        )
        self.stdout_color = should_use_color(
            self.stdout, no_color=self.no_color, force_color=force_color
        )
        self._lock = threading.Lock()
        self._banner_printed = False

    def _paint(self, text: str, code: str, *, color: bool) -> str:
        if not color or not code:
            return text
        return f"{code}{text}{RESET}"

    def _tag(self, label: str, code: str, *, color: bool) -> str:
        if not color:
            return f"[{label}]"
        return f"[{code}{label}{RESET}]"

    def _write_err(self, line: str) -> None:
        with self._lock:
            _safe_write(self.stderr, line + "\n")

    def out(self, line: str = "") -> None:
        """Write a result or machine-readable line to stdout."""
        with self._lock:
            _safe_write(self.stdout, line + "\n")

    def banner(
        self,
        version: str,
        subtitle: str = "Dynamic out-of-band SSRF audit toolkit",
    ) -> None:
        """Print the pure-ASCII subfinder-style logo banner once to stderr."""
        if self.verbosity < NORMAL or not self.show_banner or self._banner_printed:
            return
        self._banner_printed = True
        c = self.stderr_color
        lines = [self._paint(line, BOLD_CYAN, color=c) for line in BANNER_LINES]
        meta = f"  {subtitle}   " + self._paint(f"v{version}", BOLD_GREEN, color=c)
        notice = self._paint("  Authorized security testing only", GRAY, color=c)
        lines.extend(["", meta, notice, ""])
        with self._lock:
            _safe_write(self.stderr, "\n".join(lines) + "\n")

    def header(self, title: str, version: str) -> None:
        """Print a compact single-line colored title for lightweight subcommands."""
        if self.verbosity < NORMAL or not self.show_banner:
            return
        c = self.stderr_color
        brand = self._paint("MorphOOB", BOLD_CYAN, color=c)
        ver = self._paint(f"v{version}", BOLD_GREEN, color=c)
        sec = self._paint(title, BOLD_WHITE, color=c)
        self._write_err(f"{brand} {ver}  {self._paint('|', GRAY, color=c)}  {sec}")

    def rule(self, title: str = "", width: int = 56) -> None:
        """Print a subtle pure-ASCII horizontal section divider to stderr."""
        if self.verbosity < NORMAL:
            return
        c = self.stderr_color
        if title:
            prefix = f"-- {title} "
            pad = "-" * max(4, width - len(prefix))
            text = prefix + pad
        else:
            text = "-" * width
        self._write_err(self._paint(text, GRAY, color=c))

    def inf(self, message: str) -> None:
        if self.verbosity < NORMAL:
            return
        c = self.stderr_color
        self._write_err(f"{self._tag('INF', CYAN, color=c)} {message}")

    def ok(self, message: str) -> None:
        if self.verbosity < NORMAL:
            return
        c = self.stderr_color
        self._write_err(f"{self._tag('OK', GREEN, color=c)} {message}")

    def vrb(self, message: str) -> None:
        if self.verbosity < VERBOSE:
            return
        c = self.stderr_color
        self._write_err(
            f"{self._tag('VRB', GRAY, color=c)} {self._paint(message, GRAY, color=c)}"
        )

    def dbg(self, message: str) -> None:
        if self.verbosity < DEBUG:
            return
        c = self.stderr_color
        self._write_err(f"{self._tag('DBG', BOLD_BLUE, color=c)} {message}")

    def llm(self, message: str, *, verbose_only: bool = False) -> None:
        if self.verbosity < (VERBOSE if verbose_only else NORMAL):
            return
        c = self.stderr_color
        self._write_err(f"{self._tag('LLM', MAGENTA, color=c)} {message}")

    def agent(self, pid: str, message: str, *, verbose_only: bool = False) -> None:
        if self.verbosity < (VERBOSE if verbose_only else NORMAL):
            return
        c = self.stderr_color
        pid_s = self._paint(f"[{pid}]", GRAY, color=c)
        self._write_err(f"{self._tag('AGT', BOLD_MAGENTA, color=c)} {pid_s} {message}")

    def agent_step(
        self, pid: str, turn: str, tool: str, ok: bool, thought: str
    ) -> None:
        if self.verbosity < VERBOSE:
            return
        c = self.stderr_color
        pid_s = self._paint(f"[{pid}]", GRAY, color=c)
        turn_s = self._paint(f"agent#{turn}", BOLD_MAGENTA, color=c)
        tool_s = self._paint(tool, CYAN, color=c)
        ok_s = self._paint(
            f"ok={'True' if ok else 'False'}",
            GREEN if ok else BOLD_YELLOW,
            color=c,
        )
        thought_txt = thought.strip() or "-"
        if not ok and c:
            thought_txt = self._paint(thought_txt, YELLOW, color=True)
        self._write_err(
            f"{self._tag('AGT', BOLD_MAGENTA, color=c)} {pid_s} {turn_s} {tool_s} {ok_s}: {thought_txt}"
        )

    def warn(self, message: str) -> None:
        if self.verbosity < NORMAL:
            return
        c = self.stderr_color
        self._write_err(f"{self._tag('WRN', YELLOW, color=c)} {message}")

    def error(self, message: str) -> None:
        """Errors are always emitted to stderr (including in silent mode)."""
        c = self.stderr_color
        self._write_err(f"{self._tag('ERR', RED, color=c)} {message}")

    def badge_line(self, label: str, style: str, message: str) -> None:
        if self.verbosity < NORMAL:
            return
        c = self.stderr_color
        self._write_err(f"{self._tag(label, style, color=c)} {message}")

    def format_finding(self, finding: Any, *, for_stdout: bool = True) -> str:
        """Format a single Finding cleanly like subfinder/nuclei result lines."""
        color = False if (for_stdout and self.verbosity == SILENT) else (
            self.stdout_color if for_stdout else self.stderr_color
        )
        label, style = _severity_label_and_style(getattr(finding, "severity", "info"))
        badge = self._tag(label, style, color=color)
        badge_pad = " " * max(0, 6 - (len(label) + 2))
        cls = str(getattr(finding, "classification", ""))
        ep = str(getattr(finding.plan, "endpoint_id", ""))
        field = str(getattr(finding.plan.inject, "path", ""))
        probe = str(getattr(finding, "probe_id", ""))
        pid = str(getattr(finding.plan, "id", ""))
        if color:
            cls_s = self._paint(f"{cls:<18}", BOLD_WHITE if cls in _POSITIVE_CLASSIFICATIONS else GRAY, color=True)
            ep_s = self._paint(ep, CYAN if cls in _POSITIVE_CLASSIFICATIONS else GRAY, color=True)
            meta = self._paint(f"field={field}  probe={probe}", GRAY, color=True)
            id_s = self._paint(f"[{pid}]", GRAY, color=True)
            return f"{badge}{badge_pad} {id_s} {cls_s} {ep_s}  {meta}"
        return f"{badge}{badge_pad} [{pid}] {cls:<18} {ep}  field={field}  probe={probe}"

    def format_plan_lines(self, plan: Any) -> list[str]:
        """Format a CarrierPlan entry for `morphoob plan`."""
        color = self.stdout_color and self.verbosity != SILENT
        chain = " -> ".join(f"{s.method} {s.path}" for s in plan.steps)
        loc = f"{plan.inject.location}:{plan.inject.path}"
        suffix = f" suffix={plan.url_suffix}" if plan.url_suffix else ""
        src = self._tag(str(plan.source), CYAN, color=color)
        pid = self._paint(f"{plan.id:<5}", BOLD_WHITE, color=color)
        conf = self._paint(f"conf={plan.confidence:.2f}", GREEN if plan.confidence >= 0.75 else YELLOW, color=color)
        chain_s = self._paint(chain, BOLD_WHITE, color=color)
        detail = self._paint(
            f"|  {loc}  carrier={plan.inject.carrier}  profile={plan.profile.kind}{suffix}",
            GRAY,
            color=color,
        )
        lines = [f"{pid} {src} {conf}  {chain_s}  {detail}"]
        if self.verbosity >= NORMAL and plan.reason:
            lines.append("      " + self._paint(str(plan.reason), GRAY, color=color))
        return lines

    def route_log(self, raw_message: str) -> None:
        """Route legacy string log messages into leveled, styled stderr output."""
        if self.verbosity == SILENT:
            return
        msg = (raw_message or "").strip()
        if not msg:
            return

        # 1. Final per-plan outcome: "[P001] => full_read (high) ..."
        m_res = _PLAN_RESULT_RE.match(msg)
        if m_res:
            pid = m_res.group("pid")
            cls = m_res.group("cls")
            sev = m_res.group("sev")
            rest = m_res.group("rest").strip()
            if cls in _POSITIVE_CLASSIFICATIONS:
                label, style = _severity_label_and_style(sev)
                if self.stderr_color and "mode=adaptive_agent" in rest:
                    rest = rest.replace(
                        "mode=adaptive_agent",
                        self._paint("mode=adaptive_agent", BOLD_MAGENTA, color=True),
                    )
                self.badge_line(label, style, f"[{pid}] {cls}  {rest}")
            elif cls == "error":
                self.warn(f"[{pid}] error  {rest}")
            else:
                self.vrb(f"[{pid}] {cls} ({sev})  {rest}")
            return

        # 2. Per-plan intermediate activity ("[P001] ..." / "[W1P001] ...")
        m_plan = _PLAN_PREFIX_RE.match(msg)
        if m_plan:
            pid = m_plan.group("pid")
            rest = m_plan.group("rest").strip()
            lower = rest.lower()
            m_agent = _AGENT_STEP_RE.match(rest)
            if m_agent:
                self.agent_step(
                    pid,
                    m_agent.group("turn"),
                    m_agent.group("tool"),
                    m_agent.group("ok") == "True",
                    m_agent.group("thought"),
                )
                return
            if lower.startswith("entering adaptive react investigator"):
                self.agent(pid, rest, verbose_only=False)
                return
            if any(
                key in lower
                for key in (
                    "internal error",
                    "engine control api unreachable",
                    "event poll failed",
                    "morph failed",
                )
            ):
                self.warn(msg)
            else:
                self.vrb(msg)
            return

        # 3. Tagged subsystem messages ("[coordinator]", "[browser]", "[static]", "[discover]", "[seed]", "[templates]")
        m_tag = _TAG_PREFIX_RE.match(msg)
        if m_tag:
            tag = m_tag.group("tag")
            rest = m_tag.group("rest")
            upper_rest = rest.upper()
            if upper_rest.startswith("WARNING ") or upper_rest.startswith("AUTH_WALL "):
                self.warn(f"[{tag}] {rest}")
                return
            if tag == "coordinator":
                if "stop-loss" in rest.lower() or "unreachable" in rest.lower():
                    self.warn(f"[coordinator] {rest}")
                else:
                    self.inf(f"[coordinator] {rest}")
                return
            if tag == "seed":
                if "matched=-" in rest:
                    self.vrb(f"[seed] {rest}")
                else:
                    self.inf(f"[seed] {rest}")
                return
            if tag == "templates":
                if "selected=[]" in rest and "syncing" not in rest.lower():
                    self.vrb(f"[templates] {rest}")
                else:
                    self.inf(f"[templates] {rest}")
                return
            if tag in {"discover", "browser", "static"}:
                lower = rest.lower()
                if "llm js-review" in lower:
                    noisy_llm = (
                        "dropped ungrounded" in lower
                        or "no structured endpoints" in lower
                    )
                    self.llm(f"[{tag}] {rest}", verbose_only=noisy_llm)
                elif "failed" in lower or "error" in lower:
                    self.warn(f"[{tag}] {rest}")
                elif any(
                    noisy in lower
                    for noisy in (
                        "openapi: none",
                        "graphql: none",
                        "js_queue=",
                        "html crawl done",
                    )
                ):
                    self.vrb(f"[{tag}] {rest}")
                else:
                    self.inf(f"[{tag}] {rest}")
                return

        # 4. Fallback
        if msg.lower().startswith("[warn]"):
            self.warn(msg[6:].strip())
        elif msg.lower().startswith("[err]") or msg.lower().startswith("[error]"):
            self.error(re.sub(r"^\[(?:err|error)\]\s*", "", msg, flags=re.IGNORECASE))
        else:
            self.inf(msg)
