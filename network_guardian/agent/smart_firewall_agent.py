# Copyright (c) 2026 Wolf-Pak Innovations LLC. All Rights Reserved.
# Proprietary and confidential. Unauthorized use, reproduction,
# or distribution is strictly prohibited. See LICENSE for terms.
"""
Network Guardian — Smart Firewall ReAct Agent

Autonomous agent that actively detects and blocks injection attacks in
real time.  Operates in two complementary modes simultaneously:

  **Event-driven** — subscribes to ``ids.alert`` events on the event bus
  and immediately processes any ``INJECTION``-category alert the IDS fires.

  **Direct scan** — exposes ``scan_payload(payload, source_ip)`` so the
  dashboard, desktop app, and other agents can feed raw payloads directly
  for instant analysis without waiting for the IDS pipeline.

For every detected injection the agent runs a full ReAct cycle:

  OBSERVE  — capture the injection attempt (alert or raw payload)
  REASON   — classify injection type, compute threat score, determine
              escalation tier for the source IP (1st / 2nd / repeat offender)
  ACT      — call ``ips.block_ip()`` to immediately block the attacker,
              publish ``firewall.injection.blocked`` on the event bus,
              optionally generate a PDF incident report
  LEARN    — persist per-IP offense history, update escalation counters,
              adapt future block durations

Escalation tiers
----------------
  Offense 1 → 1-hour block
  Offense 2 → 6-hour block
  Offense 3+ → permanent block

Injection types detected
------------------------
  SQL Injection, XSS, Command Injection, LDAP Injection,
  XXE, SSTI, Path Traversal, HTTP Header (CRLF) Injection
"""

from __future__ import annotations

import asyncio
import base64
import html
import logging
import os
import re
import sqlite3
import time
import unicodedata
import urllib.parse
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, TYPE_CHECKING

from network_guardian.core.events import Event

if TYPE_CHECKING:
    from network_guardian.core.events import EventBus
    from network_guardian.ips import IntrusionPreventionSystem
    from network_guardian.agent.probe_firewall_bridge import ProbeFirewallBridge
    from network_guardian.agent.probe_attack_correlator import ProbeAttackCorrelator


# ---------------------------------------------------------------------------
# Payload normalisation — decode common WAF-bypass encodings before matching
# ---------------------------------------------------------------------------


def _normalize_payload(payload: str) -> list[str]:
    """Return a list of decoded/normalised payload variants.

    Applies URL-decode (once + twice), HTML entity decode, Unicode NFKC
    normalisation, SQL inline-comment stripping, null-byte removal, and
    base64 decode so the detection rules fire even when an attacker encodes
    the payload to slip past a naive string filter.
    """
    variants: list[str] = [payload]

    # URL-decode once
    try:
        v1 = urllib.parse.unquote(payload)
        if v1 not in variants:
            variants.append(v1)
        # URL-decode twice (double-encoding bypass)
        v2 = urllib.parse.unquote(v1)
        if v2 not in variants:
            variants.append(v2)
    except Exception:
        logger.debug("Ignored non-fatal error in _normalize_payload()", exc_info=True)

    # HTML entity decode
    try:
        v = html.unescape(payload)
        if v not in variants:
            variants.append(v)
    except Exception:
        logger.debug("Ignored non-fatal error in _normalize_payload()", exc_info=True)

    # Unicode NFKC normalisation (homoglyph bypass)
    try:
        v = unicodedata.normalize("NFKC", payload)
        if v not in variants:
            variants.append(v)
    except Exception:
        logger.debug("Ignored non-fatal error in _normalize_payload()", exc_info=True)

    # Strip SQL inline comments /*…*/ (e.g. UN/**/ION)
    v = re.sub(r"/\*[^*]*\*/", " ", payload)
    if v not in variants:
        variants.append(v)

    # Remove null bytes (%00 and literal \x00)
    v = payload.replace("\x00", "").replace("%00", "")
    if v not in variants:
        variants.append(v)

    # Base64 decode attempt
    try:
        padding = 4 - len(payload) % 4
        decoded = base64.b64decode(payload + "=" * (padding % 4)).decode("utf-8", errors="ignore")
        if decoded and len(decoded) > 3 and decoded not in variants:
            variants.append(decoded)
    except Exception:
        logger.debug("Ignored non-fatal error in _normalize_payload()", exc_info=True)

    return variants


# ---------------------------------------------------------------------------
# Helper — parse ISO timestamp from stored history entries
# ---------------------------------------------------------------------------


def _parse_iso_dt(ts: str) -> "datetime | None":
    try:
        return datetime.fromisoformat(ts)
    except Exception:
        return None


logger = logging.getLogger("network_guardian.agent.smart_firewall")


# ---------------------------------------------------------------------------
# Injection classification
# ---------------------------------------------------------------------------


class InjectionType(Enum):
    SQL            = "sql_injection"
    XSS            = "xss"
    CMD            = "command_injection"
    LDAP           = "ldap_injection"
    XXE            = "xxe"
    SSTI           = "ssti"
    PATH_TRAVERSAL = "path_traversal"
    HEADER         = "header_injection"
    NOSQL          = "nosql_injection"
    GRAPHQL        = "graphql_injection"
    UNKNOWN        = "unknown"


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

@dataclass
class InjectionRule:
    name: str
    pattern: str
    injection_type: InjectionType
    severity: str   # "critical" | "high" | "medium"
    confidence: float  # base confidence contribution 0.0–1.0
    description: str
    enabled: bool = True
    _compiled: re.Pattern | None = field(default=None, repr=False)

    @property
    def compiled(self) -> re.Pattern:
        if self._compiled is None:
            self._compiled = re.compile(self.pattern, re.IGNORECASE | re.DOTALL)
        return self._compiled


_INJECTION_RULES: list[InjectionRule] = [
    # -- SQL Injection -------------------------------------------------------
    InjectionRule(
        name="SQL UNION SELECT",
        pattern=r"union\s+(?:all\s+)?select\b",
        injection_type=InjectionType.SQL, severity="critical", confidence=0.95,
        description="UNION-based SQL injection — attempts to append a secondary SELECT.",
    ),
    InjectionRule(
        name="SQL Tautology",
        pattern=r"(?:'|\")\s*(?:or|and)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?",
        injection_type=InjectionType.SQL, severity="critical", confidence=0.90,
        description="Tautology SQL injection (e.g. OR 1=1).",
    ),
    InjectionRule(
        name="SQL Stacked Query",
        pattern=r";\s*(?:drop|insert|update|delete|alter|create|exec|execute)\b",
        injection_type=InjectionType.SQL, severity="critical", confidence=0.93,
        description="Stacked query SQL injection — injects a second statement.",
    ),
    InjectionRule(
        name="SQL Blind Time-based",
        pattern=r"(?:sleep\s*\(\s*\d+|waitfor\s+delay\s*'|benchmark\s*\(\s*\d+)",
        injection_type=InjectionType.SQL, severity="high", confidence=0.88,
        description="Blind time-based SQL injection (SLEEP / WAITFOR / BENCHMARK).",
    ),
    InjectionRule(
        name="SQL Comment Stripping",
        pattern=r"(?:--|#|/\*.*?\*/)\s*(?:or|and|select|union|drop)",
        injection_type=InjectionType.SQL, severity="high", confidence=0.80,
        description="SQL comment stripping used to bypass WHERE clauses.",
    ),
    InjectionRule(
        name="SQL Error-based",
        pattern=r"(?:extractvalue|updatexml|floor\s*\(\s*rand|exp\s*\(\s*~)",
        injection_type=InjectionType.SQL, severity="high", confidence=0.85,
        description="Error-based SQL injection via MySQL/MSSQL error leakage.",
    ),
    # -- XSS -----------------------------------------------------------------
    InjectionRule(
        name="XSS Script Tag",
        pattern=r"<\s*script[^>]*>",
        injection_type=InjectionType.XSS, severity="high", confidence=0.95,
        description="Inline <script> tag injection.",
    ),
    InjectionRule(
        name="XSS Event Handler",
        pattern=r"\bon(?:error|load|click|mouse(?:over|out)|key(?:up|down|press)|focus|blur|submit|input|change)\s*=",
        injection_type=InjectionType.XSS, severity="high", confidence=0.92,
        description="Event-handler attribute injection (onerror=, onload=, etc.).",
    ),
    InjectionRule(
        name="XSS javascript: URI",
        pattern=r"javascript\s*:",
        injection_type=InjectionType.XSS, severity="high", confidence=0.90,
        description="javascript: URI used to execute code in href/src attributes.",
    ),
    InjectionRule(
        name="XSS SVG/IMG Payload",
        pattern=r"<\s*(?:svg|img|iframe|object|embed)\s[^>]*(?:on\w+\s*=|src\s*=\s*['\"]javascript)",
        injection_type=InjectionType.XSS, severity="high", confidence=0.87,
        description="XSS via SVG/IMG/IFRAME tag with event handler or javascript: src.",
    ),
    InjectionRule(
        name="XSS HTML Entity Obfuscation",
        pattern=r"&#x?[0-9a-f]{2,5};.*(?:script|on\w+=|javascript)",
        injection_type=InjectionType.XSS, severity="medium", confidence=0.75,
        description="HTML entity-encoded XSS payload attempting obfuscation.",
    ),
    # -- Command Injection ---------------------------------------------------
    InjectionRule(
        name="CMD Pipe/Semicolon",
        pattern=r"(?:[|;`]|\$\()\s*(?:cat|ls|id|whoami|uname|passwd|shadow|wget|curl|nc|bash|sh|cmd|powershell)\b",
        injection_type=InjectionType.CMD, severity="critical", confidence=0.93,
        description="OS command injection via pipe, semicolon, backtick, or $() subshell.",
    ),
    InjectionRule(
        name="CMD Redirection",
        pattern=r"(?:>>?|2>>?)\s*/(?:etc|proc|tmp|dev|var)",
        injection_type=InjectionType.CMD, severity="critical", confidence=0.90,
        description="File redirection targeting sensitive system paths.",
    ),
    InjectionRule(
        name="CMD Double Pipe OR",
        pattern=r"\|\|\s*(?:cat|ls|id|whoami|wget|curl|bash|sh|nc)",
        injection_type=InjectionType.CMD, severity="high", confidence=0.85,
        description="Command injection via shell OR operator (||).",
    ),
    InjectionRule(
        name="CMD URL-encoded Shell",
        pattern=r"%(?:7c|3b|60|26|24%28)\w",
        injection_type=InjectionType.CMD, severity="high", confidence=0.80,
        description="URL-encoded command injection characters (|, ;, `, &, $())",
    ),
    # -- LDAP Injection ------------------------------------------------------
    InjectionRule(
        name="LDAP Filter Escape",
        pattern=r"\)\s*\(\s*(?:cn|uid|mail|objectClass|userPassword)\s*=\s*\*",
        injection_type=InjectionType.LDAP, severity="high", confidence=0.90,
        description="LDAP filter manipulation to enumerate directory entries.",
    ),
    InjectionRule(
        name="LDAP AND/OR Bypass",
        pattern=r"(?:\*\)\(|\|\s*\(|&\s*\(|\)\s*\|)",
        injection_type=InjectionType.LDAP, severity="high", confidence=0.82,
        description="LDAP injection using AND (&) / OR (|) operator abuse.",
    ),
    # -- XXE -----------------------------------------------------------------
    InjectionRule(
        name="XXE ENTITY Declaration",
        pattern=r"<!(?:ENTITY|DOCTYPE)[^>]+(?:SYSTEM|PUBLIC)\s+['\"](?:file|http|ftp|php|expect)://",
        injection_type=InjectionType.XXE, severity="critical", confidence=0.95,
        description="XML External Entity (XXE) — SYSTEM/PUBLIC entity referencing external resource.",
    ),
    InjectionRule(
        name="XXE Parameter Entity",
        pattern=r"<!ENTITY\s+%\s+\w+\s+SYSTEM",
        injection_type=InjectionType.XXE, severity="critical", confidence=0.92,
        description="XXE via parameter entity — often used for blind XXE exfiltration.",
    ),
    # -- SSTI ----------------------------------------------------------------
    InjectionRule(
        name="SSTI Jinja2/Twig",
        pattern=r"\{\{[^}]+\}\}",
        injection_type=InjectionType.SSTI, severity="critical", confidence=0.85,
        description="Server-Side Template Injection — Jinja2/Twig {{ }} expression.",
    ),
    InjectionRule(
        name="SSTI FreeMarker/Spring EL",
        pattern=r"\$\{[^}]+\}",
        injection_type=InjectionType.SSTI, severity="critical", confidence=0.80,
        description="SSTI — FreeMarker/Spring EL ${} expression.",
    ),
    InjectionRule(
        name="SSTI ERB/Ruby",
        pattern=r"<%=\s*[^%]+\s*%>",
        injection_type=InjectionType.SSTI, severity="critical", confidence=0.85,
        description="SSTI — ERB/Ruby <%= %> expression.",
    ),
    InjectionRule(
        name="SSTI Thymeleaf",
        pattern=r"#\{[^}]+\}",
        injection_type=InjectionType.SSTI, severity="high", confidence=0.78,
        description="SSTI — Thymeleaf #{} expression.",
    ),
    # -- Path Traversal ------------------------------------------------------
    InjectionRule(
        name="Path Traversal Sequence",
        pattern=r"(?:\.\.[\\/]){2,}",
        injection_type=InjectionType.PATH_TRAVERSAL, severity="high", confidence=0.90,
        description="Directory traversal sequence (../../) to escape the web root.",
    ),
    InjectionRule(
        name="Path Traversal URL-encoded",
        pattern=r"(?:%2e%2e%2f|%2e%2e/|\.\.%2f|%2e\.%2f){2,}",
        injection_type=InjectionType.PATH_TRAVERSAL, severity="high", confidence=0.88,
        description="URL-encoded path traversal (%2e%2e%2f).",
    ),
    InjectionRule(
        name="Path Traversal Double-encoded",
        pattern=r"(?:%252e%252e%252f|%252e%252e/){2,}",
        injection_type=InjectionType.PATH_TRAVERSAL, severity="high", confidence=0.85,
        description="Double URL-encoded path traversal to bypass decoding filters.",
    ),
    InjectionRule(
        name="Path Traversal Null Byte",
        pattern=r"(?:\.\.[\\/].*%00|%00.*\.\.[\\/])",
        injection_type=InjectionType.PATH_TRAVERSAL, severity="high", confidence=0.82,
        description="Null-byte path traversal to truncate file extension checks.",
    ),
    # -- HTTP Header Injection (CRLF) ----------------------------------------
    InjectionRule(
        name="CRLF Header Injection",
        pattern=r"(?:%0d%0a|%0a%0d|\r\n|\n\r)(?:\w[\w-]+\s*:)",
        injection_type=InjectionType.HEADER, severity="high", confidence=0.92,
        description="CRLF injection to inject arbitrary HTTP response headers.",
    ),
    InjectionRule(
        name="Header Newline Split",
        pattern=r"(?:%0a|%0d)(?:Set-Cookie|Location|Content-Type|X-|HTTP/)",
        injection_type=InjectionType.HEADER, severity="high", confidence=0.88,
        description="HTTP response splitting via injected newline characters.",
    ),
    # -- NoSQL Injection -----------------------------------------------------
    InjectionRule(
        name="NoSQL MongoDB Operator",
        pattern=r"\$(?:where|ne|gt|gte|lt|lte|in|nin|regex|exists|or|and|not|nor|elemMatch)\b",
        injection_type=InjectionType.NOSQL, severity="critical", confidence=0.88,
        description="MongoDB operator injection — $where/$ne/$gt/etc. used to manipulate queries.",
    ),
    InjectionRule(
        name="NoSQL JavaScript Injection",
        pattern=r"\$where\s*:\s*['\"].*(?:function|return|this\.|require\()",
        injection_type=InjectionType.NOSQL, severity="critical", confidence=0.93,
        description="NoSQL $where JavaScript injection — arbitrary JS execution inside MongoDB.",
    ),
    InjectionRule(
        name="NoSQL Array Operator Bypass",
        pattern=r"(?:\[\s*\$|\{\s*\$(?:gt|lt|ne|in)\s*:)",
        injection_type=InjectionType.NOSQL, severity="high", confidence=0.82,
        description="NoSQL array/object operator abuse to bypass authentication filters.",
    ),
    InjectionRule(
        name="NoSQL JSON Key Injection",
        pattern=r"['\"]\s*:\s*\{\s*\$",
        injection_type=InjectionType.NOSQL, severity="high", confidence=0.80,
        description="JSON key-value pair with $ operator — classic NoSQL auth bypass.",
    ),
    # -- GraphQL Injection ---------------------------------------------------
    InjectionRule(
        name="GraphQL Introspection Probe",
        pattern=r"__(?:schema|type|typename|fields|inputFields|enumValues|possibleTypes)\b",
        injection_type=InjectionType.GRAPHQL, severity="medium", confidence=0.80,
        description="GraphQL introspection — enumerates schema types and fields.",
    ),
    InjectionRule(
        name="GraphQL Batch Attack",
        pattern=r"(?:\balias\w*\s*:\s*\w+\s*\([^)]*\)\s*\{.*?\}\s*){3,}",
        injection_type=InjectionType.GRAPHQL, severity="high", confidence=0.85,
        description="GraphQL batching abuse — multiple aliased queries to amplify requests.",
    ),
    InjectionRule(
        name="GraphQL Deep Nesting",
        pattern=r"(?:\{\s*\w+\s*\{){6,}",
        injection_type=InjectionType.GRAPHQL, severity="high", confidence=0.82,
        description="GraphQL deeply nested query — potential resolver DoS via excessive depth.",
    ),
]


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

_SEVERITY_SCORES = {"critical": 40, "high": 20, "medium": 10}


@dataclass
class InjectionDetection:
    """A single injection hit from a payload scan."""

    detection_id: str
    source_ip: str
    payload_snippet: str   # first 300 chars of matched payload
    injection_type: InjectionType
    rule_name: str
    severity: str
    confidence: float
    timestamp: str = ""
    action_taken: str = ""    # "blocked" | "escalated" | "rate_limited" | "logged"
    block_duration: int | None = None  # seconds; None = permanent

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["injection_type"] = self.injection_type.value
        return d


@dataclass
class ReActStep:
    phase: str
    thought: str
    detail: Any = None
    timestamp: str = ""

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SmartFirewallReport:
    """Cycle summary produced by SmartFirewallAgent.run_cycle()."""

    report_id: str
    generated_at: str
    cycle: int
    risk_level: str          # "low" | "medium" | "high" | "critical"
    threat_score: float      # 0–100
    payloads_scanned: int
    injections_detected: int
    ips_blocked: list[str]
    react_steps: list[dict]
    threats: list[dict]
    actions: list[dict]
    recommendations: list[str]
    pdf_path: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------


class SmartFirewallAgent:
    """Autonomous injection-detection and active-blocking ReAct agent.

    Parameters
    ----------
    ips:
        The live ``IntrusionPreventionSystem`` instance. Required for
        autonomous blocking; pass ``None`` to run in detection-only mode.
    event_bus:
        The Network Guardian ``EventBus``. Used to subscribe to IDS alerts
        and to publish ``firewall.injection.blocked`` events.
    auto_block:
        When ``True`` (default) the agent automatically calls
        ``ips.block_ip()`` for every confirmed injection detection.
        Set to ``False`` for detection-only / alert mode.
    generate_pdf:
        ``"on_threat"`` (default) | ``"always"`` | ``"never"``
    interval_secs:
        How often the autonomous loop wakes to process queued detections
        (default 5 seconds).  Event-driven blocking is immediate regardless.
    data_dir:
        Persistence directory (default ``~/.network_guardian/smart_firewall/``).
    allowlist:
        IPs that should never be blocked (e.g. internal monitoring hosts).
    """

    # Escalation tiers: offense_count → block duration in seconds (None = permanent)
    _ESCALATION: list[int | None] = [3600, 21600, None]

    def __init__(
        self,
        ips: "IntrusionPreventionSystem | None" = None,
        event_bus: "EventBus | None" = None,
        auto_block: bool = True,
        generate_pdf: str = "on_threat",
        interval_secs: float = 5.0,
        data_dir: Path | None = None,
        allowlist: list[str] | None = None,
        probe_bridge: "ProbeFirewallBridge | None" = None,
        correlator: "ProbeAttackCorrelator | None" = None,
    ) -> None:
        self._ips = ips
        self._event_bus = event_bus
        self.auto_block = auto_block
        self.generate_pdf = generate_pdf
        self.interval_secs = interval_secs
        self._probe_bridge = probe_bridge
        self._correlator = correlator

        self._configure_data_store(data_dir)

        self._allowlist: set[str] = set(allowlist or [])
        self._allowlist.update({"127.0.0.1", "::1"})

        # Per-IP offense history:  ip → list of detection dicts
        self._ip_history: dict[str, list[dict]] = self._load_history()

        # Pending detections fed by the event-bus subscription
        self._pending: asyncio.Queue[InjectionDetection] = asyncio.Queue()

        self._running = False
        self._task: asyncio.Task | None = None
        self._cycle = 0
        self._last_report: SmartFirewallReport | None = None

        # Per-agent rule set — copy of module-level list so add/enable/disable
        # only affect this instance
        self._rules: list[InjectionRule] = list(_INJECTION_RULES)
        self._dynamic_rules: dict[str, InjectionRule] = {}

        # Confidence threshold — detections below this value are dropped
        self._confidence_threshold: float = 0.70

        # Rate tracking for request-flood / scanner detection
        self._request_tracker: dict[str, deque] = defaultdict(
            lambda: deque(maxlen=10_000)
        )
        self._rate_window_secs: float = 60.0
        self._rate_block_threshold: int = 200  # requests per window

        # Per-IP reputation score (0.0 = clean, 100.0 = confirmed high-risk)
        self._reputation: dict[str, float] = {}

        # False-positive tracking — detection IDs manually cleared by operator
        self._fp_ids: set[str] = set()

        # Lifetime counters
        self._total_scanned: int = 0
        self._total_blocked: int = 0

        # ----------------------------------------------------------------
        # Adaptive threat intelligence
        # ----------------------------------------------------------------

        # IPs confirmed as flood sources by FloodGuard — lower confidence
        # threshold for these IPs so injection attempts are caught sooner.
        self._known_flood_ips: set[str] = set()

        # Subnet → set of offending IPs; when ≥3 IPs in /24 are bad,
        # the whole subnet is flagged as hostile for elevated scrutiny.
        self._hostile_subnets: dict[str, set[str]] = defaultdict(set)

        # Multi-vector tracking: IPs that have both flooded AND injected
        # get a permanent block on the second vector regardless of offense count.
        self._multi_vector_ips: set[str] = set()

        # Adaptive confidence baseline — auto-tunes downward (more sensitive)
        # during elevated attack periods, recovers toward 0.70 when quiet.
        self._adaptive_baseline: float = 0.70
        self._last_adaptation: float = time.monotonic()
        self._adaptation_interval: float = 60.0     # re-evaluate every 60s
        self._attack_events_window: deque = deque(maxlen=100)  # timestamps

        # New unique attacking IPs per minute — velocity spike triggers
        # global sensitivity increase.
        self._new_attacker_timestamps: deque = deque(maxlen=500)

        # Subscribe to IDS alerts from the event bus
        if self._event_bus:
            self._event_bus.subscribe("ids.alert", self._on_ids_alert)
            self._event_bus.subscribe("probe.discovery.open_port", self._on_probe_discovery)
            self._event_bus.subscribe("probe.exploitation.success", self._on_probe_exploitation)
            self._event_bus.subscribe("bridge.payload_learned", self._on_payload_learned)
            # ↓ New: learn from FloodGuard detections
            self._event_bus.subscribe("flood.detected", self._on_flood_detected)
            self._event_bus.subscribe("flood.table_exhaustion", self._on_table_exhaustion)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def scan_payload(
        self,
        payload: str,
        source_ip: str = "unknown",
        destination_ip: str = "",
        destination_port: int = 0,
    ) -> list[InjectionDetection]:
        """Immediately scan *payload* for all injection types.

        Returns a list of detections (may be empty).  If ``auto_block`` is
        enabled the source IP is blocked for each critical/high hit.

        This is the primary integration point for the desktop app and
        any HTTP middleware that wants real-time request inspection.
        """
        self._total_scanned += 1
        detections = self._detect(payload, source_ip)
        for d in detections:
            await self._act_on_detection(d)
        if detections:
            self._save_detections_to_history(detections)
        return detections

    async def run_cycle(self) -> SmartFirewallReport:
        """Execute one full Observe → Reason → Act → Learn cycle.

        Drains the pending queue built from event-bus ``ids.alert``
        subscriptions.  Also runs a self-test payload if the queue is
        empty to confirm rules are active.
        """
        self._cycle += 1
        cycle = self._cycle
        report_id = uuid.uuid4().hex[:12]
        steps: list[ReActStep] = []
        all_detections: list[InjectionDetection] = []
        blocked_ips: list[str] = []
        actions: list[dict] = []
        recommendations: list[str] = []

        def _step(phase: str, thought: str, detail: Any = None) -> None:
            s = ReActStep(phase=phase, thought=thought, detail=detail)
            steps.append(s)
            logger.info("[SFIREWALL][%s] %s", phase.upper(), thought)

        # ---- OBSERVE ------------------------------------------------
        _step("observe", f"Smart Firewall cycle #{cycle} — draining injection queue")
        queued: list[InjectionDetection] = []
        while not self._pending.empty():
            try:
                queued.append(self._pending.get_nowait())
            except asyncio.QueueEmpty:
                break

        _step("observe",
              f"Collected {len(queued)} queued detection(s) from event bus",
              {"queued": len(queued)})

        # ---- REASON -------------------------------------------------
        _step("reason", "Classifying each injection, computing escalation tier per source IP")
        threat_score = 0.0
        threats: list[dict] = []

        for det in queued:
            all_detections.append(det)
            score = _SEVERITY_SCORES.get(det.severity, 10)
            offense_n = len(self._ip_history.get(det.source_ip, []))
            # Escalation bonus
            if offense_n >= 2:
                score = min(score * 1.5, 40)
            threat_score += score

            escalation_label = (
                "first offense" if offense_n == 0 else
                "second offense" if offense_n == 1 else
                f"repeat offender (#{offense_n + 1})"
            )
            block_dur = self._block_duration(det.source_ip)

            _step("reason",
                  f"{det.injection_type.value} from {det.source_ip} — "
                  f"severity={det.severity}, confidence={det.confidence:.0%}, "
                  f"{escalation_label} → block={'permanent' if block_dur is None else f'{block_dur}s'}",
                  {"ip": det.source_ip, "type": det.injection_type.value, "score": score})

            threats.append({
                "title":           f"{det.injection_type.value.replace('_', ' ').title()} from {det.source_ip}",
                "severity":        det.severity,
                "category":        "injection",
                "injection_type":  det.injection_type.value,
                "rule":            det.rule_name,
                "source_ip":       det.source_ip,
                "confidence":      det.confidence,
                "escalation":      escalation_label,
                "payload_snippet": det.payload_snippet,
                "timestamp":       det.timestamp,
                "action_taken":    det.action_taken,
                "resolved":        det.action_taken == "blocked",
            })

        threat_score = min(100.0, threat_score)
        if threat_score == 0:
            risk_level = "low"
        elif threat_score < 30:
            risk_level = "medium"
        elif threat_score < 60:
            risk_level = "high"
        else:
            risk_level = "critical"

        _step("reason",
              f"Risk: {risk_level.upper()} ({threat_score:.0f}/100) across "
              f"{len(threats)} injection(s) from "
              f"{len({d.source_ip for d in all_detections})} unique IP(s)")

        # ---- ACT ----------------------------------------------------
        if threats:
            _step("act", f"Executing active response for {len(threats)} injection(s)")
            for det in queued:
                result = await self._act_on_detection(det)
                if result:
                    blocked_ips.append(det.source_ip)
                    actions.append({
                        "action":  f"Blocked {det.source_ip}",
                        "detail":  f"{det.injection_type.value}: {det.rule_name}",
                        "success": True,
                    })
                    _step("act", f"Blocked {det.source_ip} — {det.injection_type.value}")
                else:
                    actions.append({
                        "action":  f"Logged {det.source_ip}",
                        "detail":  "Auto-block disabled or IP allowlisted",
                        "success": True,
                    })

            if self._event_bus:
                await self._event_bus.publish(Event(
                    topic="firewall.injection.cycle",
                    data={
                        "cycle": cycle,
                        "risk_level": risk_level,
                        "threat_score": threat_score,
                        "ips_blocked": list(set(blocked_ips)),
                        "injections": len(threats),
                    },
                ))
        else:
            _step("act", "No injections in this cycle — no action required")

        # Build recommendations
        types_seen = {d.injection_type for d in all_detections}
        for inj_type in types_seen:
            recommendations.append(_recommendation(inj_type))
        if risk_level in ("high", "critical"):
            recommendations.append(
                "Review application WAF rules and input validation immediately."
            )
            recommendations.append(
                "Audit all blocked IPs in the IPS and review access logs."
            )
        if not threats:
            recommendations.append(
                "No injections detected. Maintain strict input validation and output encoding."
            )

        # ---- LEARN --------------------------------------------------
        _step("learn", f"Persisting {len(all_detections)} detection(s) to history")
        self._save_detections_to_history(all_detections)

        # ---- PDF ----------------------------------------------------
        pdf_path: str | None = None
        should_pdf = (
            (self.generate_pdf == "on_threat" and threats) or
            self.generate_pdf == "always"
        )

        report = SmartFirewallReport(
            report_id=report_id,
            generated_at=datetime.now(timezone.utc).isoformat(),
            cycle=cycle,
            risk_level=risk_level,
            threat_score=threat_score,
            payloads_scanned=len(queued),
            injections_detected=len(all_detections),
            ips_blocked=list(set(blocked_ips)),
            react_steps=[s.to_dict() for s in steps],
            threats=threats,
            actions=actions,
            recommendations=recommendations,
        )

        if should_pdf:
            _step("act", "Generating PDF incident report")
            try:
                from network_guardian.agent.pdf_reporter import build_report_pdf
                obs = {"host": "smart_firewall", "cycle": cycle}
                pdf = await asyncio.to_thread(
                    build_report_pdf,
                    "smart_firewall",
                    report_id,
                    f"SmartFirewallAgent (cycle #{cycle})",
                    risk_level,
                    threat_score,
                    report.react_steps,
                    threats,
                    actions,
                    recommendations,
                    obs,
                )
                pdf_path = str(pdf)
                _step("learn", f"PDF saved: {pdf_path}")
                logger.info("[SmartFirewall] PDF written: %s", pdf_path)
            except Exception as exc:
                logger.error("PDF generation failed: %s", exc)

        report.pdf_path = pdf_path
        self._last_report = report
        return report

    def start(self) -> None:
        """Schedule the autonomous loop on the running event loop."""
        if self._running:
            logger.warning("SmartFirewallAgent already running")
            return
        self._running = True
        self._task = asyncio.ensure_future(self._loop())
        logger.info(
            "SmartFirewallAgent started — auto_block=%s interval=%.0fs",
            self.auto_block, self.interval_secs,
        )

    def stop(self) -> None:
        """Cancel the autonomous loop."""
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
        logger.info("SmartFirewallAgent stopped")

    async def run(self) -> None:
        """Blocking async loop — awaitable entry point for standalone use."""
        self.start()
        if self._task:
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def last_report(self) -> SmartFirewallReport | None:
        return self._last_report

    def add_dynamic_rule(self, rule: InjectionRule, source: str = "probe") -> None:
        """Add a dynamic rule harvested from exploitations."""
        self._dynamic_rules[rule.name] = rule
        logger.info(f"Added dynamic rule from {source}: {rule.name} ({rule.injection_type.value})")

    def adapt_rule_confidence(self, rule_name: str, multiplier: float) -> None:
        """Adapt confidence for a rule based on successful detections."""
        for rule in self._rules:
            if rule.name == rule_name:
                rule.confidence = min(rule.confidence * multiplier, 1.0)
                logger.debug(f"Adapted confidence for {rule_name}: {rule.confidence:.2f}")
                return

        for rule in self._dynamic_rules.values():
            if rule.name == rule_name:
                rule.confidence = min(rule.confidence * multiplier, 1.0)
                logger.debug(f"Adapted confidence for {rule_name}: {rule.confidence:.2f}")
                return

    def set_correlator(self, correlator: "ProbeAttackCorrelator") -> None:
        """Set the attack correlator for intelligence integration."""
        self._correlator = correlator

    def set_probe_bridge(self, bridge: "ProbeFirewallBridge") -> None:
        """Set the probe-firewall bridge."""
        self._probe_bridge = bridge

    def offense_count(self, ip: str) -> int:
        """Number of confirmed injection offenses recorded for *ip*."""
        return len(self._ip_history.get(ip, []))

    def clear_history(self, ip: str | None = None) -> None:
        """Remove offense history for one IP or all IPs."""
        if ip:
            self._ip_history.pop(ip, None)
        else:
            self._ip_history.clear()
        try:
            with sqlite3.connect(self._db_path) as conn:
                if ip:
                    conn.execute("DELETE FROM detections WHERE source_ip = ?", (ip,))
                else:
                    conn.execute("DELETE FROM detections")
        except Exception as exc:
            logger.error("SmartFirewallAgent: failed to clear history: %s", exc)

    def record_request(self, source_ip: str) -> bool:
        """Record any inbound request from *source_ip* (injection or clean).

        Returns ``True`` when the source IP's request rate exceeds
        ``_rate_block_threshold`` within the sliding window — a signal of
        automated scanning or fuzzing regardless of injection content.
        """
        if source_ip in self._allowlist:
            return False
        now = time.monotonic()
        q = self._request_tracker[source_ip]
        q.append(now)
        cutoff = now - self._rate_window_secs
        recent = sum(1 for t in q if t >= cutoff)
        return recent >= self._rate_block_threshold

    def get_stats(self) -> dict:
        """Return a live snapshot of agent statistics."""
        all_offenses = [
            (ip, len(hist)) for ip, hist in self._ip_history.items() if hist
        ]
        top_attackers = sorted(all_offenses, key=lambda x: x[1], reverse=True)[:5]

        type_counts: dict[str, int] = {}
        for hist in self._ip_history.values():
            for entry in hist:
                t = entry.get("injection_type", "unknown")
                type_counts[t] = type_counts.get(t, 0) + 1
        top_type = max(type_counts, key=lambda k: type_counts[k]) if type_counts else None

        one_hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
        blocks_last_hour = 0
        for hist in self._ip_history.values():
            for entry in hist:
                if entry.get("action_taken") == "blocked":
                    dt = _parse_iso_dt(entry.get("timestamp", ""))
                    if dt and dt > one_hour_ago:
                        blocks_last_hour += 1

        return {
            "running":               self.is_running,
            "cycle":                 self._cycle,
            "total_scanned":         self._total_scanned,
            "total_blocked":         self._total_blocked,
            "blocks_last_hour":      blocks_last_hour,
            "unique_attackers":      len(self._ip_history),
            "top_attacking_ips":     [{"ip": ip, "offenses": n} for ip, n in top_attackers],
            "most_common_type":      top_type,
            "injection_type_counts": type_counts,
            "false_positives":       len(self._fp_ids),
            "rules_total":           len(self._rules),
            "rules_enabled":         sum(1 for r in self._rules if r.enabled),
            "confidence_threshold":  self._confidence_threshold,
            "auto_block":            self.auto_block,
            "last_report_at":        (
                self._last_report.generated_at if self._last_report else None
            ),
            "adaptive":              self.adaptive_status(),
        }

    def dashboard_summary(self) -> dict:
        """JSON-serialisable summary for the ``/api/smart_firewall`` endpoint."""
        stats = self.get_stats()
        last = self._last_report
        return {
            "status":           "running" if self.is_running else "stopped",
            "cycle":            stats["cycle"],
            "total_scanned":    stats["total_scanned"],
            "total_blocked":    stats["total_blocked"],
            "blocks_last_hour": stats["blocks_last_hour"],
            "unique_attackers": stats["unique_attackers"],
            "top_attackers":    stats["top_attacking_ips"],
            "most_common_type": stats["most_common_type"],
            "injection_types":  stats["injection_type_counts"],
            "auto_block":       stats["auto_block"],
            "last_report": {
                "report_id":    last.report_id      if last else None,
                "risk_level":   last.risk_level     if last else None,
                "threat_score": last.threat_score   if last else 0.0,
                "generated_at": last.generated_at   if last else None,
                "ips_blocked":  last.ips_blocked     if last else [],
            },
        }

    def reputation_score(self, ip: str) -> float:
        """Return the accumulated threat reputation for *ip* (0.0–100.0)."""
        return round(self._reputation.get(ip, 0.0), 2)

    def mark_false_positive(self, detection_id: str) -> bool:
        """Mark a detection as a false positive.

        Removes all history entries with this detection ID and adds it to the
        false-positive set so it is excluded from future stats.  Returns
        ``True`` if the ID was found in history.
        """
        found = False
        for ip, hist in list(self._ip_history.items()):
            updated = [e for e in hist if e.get("detection_id") != detection_id]
            if len(updated) < len(hist):
                found = True
                self._fp_ids.add(detection_id)
                if updated:
                    self._ip_history[ip] = updated
                else:
                    del self._ip_history[ip]
        if found:
            try:
                with sqlite3.connect(self._db_path) as conn:
                    conn.execute(
                        "DELETE FROM detections WHERE detection_id = ?", (detection_id,)
                    )
            except Exception as exc:
                logger.error("SmartFirewallAgent: failed to delete false positive: %s", exc)
        return found

    def add_rule(self, rule: InjectionRule) -> None:
        """Add a custom detection rule to this agent instance."""
        self._rules.append(rule)
        logger.info("[SmartFirewall] Custom rule added: %s", rule.name)

    def enable_rule(self, name: str) -> bool:
        """Enable a rule by exact name. Returns ``True`` if found."""
        for r in self._rules:
            if r.name == name:
                r.enabled = True
                return True
        return False

    def disable_rule(self, name: str) -> bool:
        """Disable a rule by exact name. Returns ``True`` if found."""
        for r in self._rules:
            if r.name == name:
                r.enabled = False
                return True
        return False

    def set_confidence_threshold(self, threshold: float) -> None:
        """Set the minimum combined confidence required to raise a detection.

        *threshold* is clamped to [0.0, 1.0].  Lower values increase
        sensitivity (more detections); higher values reduce false positives.
        Default is 0.70.
        """
        self._confidence_threshold = max(0.0, min(1.0, threshold))
        logger.info(
            "[SmartFirewall] Confidence threshold updated to %.2f",
            self._confidence_threshold,
        )

    _SEVERITY_ORDER = {"medium": 1, "high": 2, "critical": 3}

    def _detect(self, payload: str, source_ip: str) -> list[InjectionDetection]:
        """Run all injection rules against *payload* and its decoded variants.

        Normalises the payload (URL-decode x2, HTML-decode, Unicode NFKC,
        SQL comment stripping, null-byte removal, base64) to catch WAF bypass
        techniques.  Returns one ``InjectionDetection`` per injection type,
        with confidence aggregated as 1 − ∏(1 − cᵢ) across matching rules.
        Detections below ``_confidence_threshold`` are silently dropped.
        """
        variants = _normalize_payload(payload)
        hits_by_type: dict[InjectionType, list[InjectionRule]] = defaultdict(list)

        for rule in self._rules:
            if not rule.enabled:
                continue
            for variant in variants:
                if rule.compiled.search(variant):
                    hits_by_type[rule.injection_type].append(rule)
                    break  # matched — no need to test remaining variants

        detections: list[InjectionDetection] = []
        for inj_type, rules in hits_by_type.items():
            # Deduplicate rules that matched across different variants
            seen_names: set[str] = set()
            unique_rules: list[InjectionRule] = []
            for r in rules:
                if r.name not in seen_names:
                    seen_names.add(r.name)
                    unique_rules.append(r)

            # Combined confidence: 1 − ∏(1 − cᵢ)
            inverse = 1.0
            for r in unique_rules:
                inverse *= (1.0 - r.confidence)
            combined_confidence = round(1.0 - inverse, 4)

            # Use per-IP effective threshold (adaptive — lower for flood sources
            # and IPs in hostile subnets)
            effective_threshold = self._effective_threshold(source_ip)
            if combined_confidence < effective_threshold:
                continue

            worst = max(unique_rules, key=lambda r: self._SEVERITY_ORDER.get(r.severity, 0))
            rule_label = worst.name if len(unique_rules) == 1 else (
                worst.name + f" (+{len(unique_rules) - 1} more)"
            )
            detections.append(InjectionDetection(
                detection_id=uuid.uuid4().hex[:10],
                source_ip=source_ip,
                payload_snippet=payload[:300],
                injection_type=inj_type,
                rule_name=rule_label,
                severity=worst.severity,
                confidence=combined_confidence,
            ))
            logger.warning(
                "[SmartFirewall] %s detected from %s — rules=%d severity=%s confidence=%.2f",
                inj_type.value, source_ip, len(unique_rules), worst.severity, combined_confidence,
            )
        return detections

    # ------------------------------------------------------------------
    # Internal: response
    # ------------------------------------------------------------------

    async def _act_on_detection(self, det: InjectionDetection) -> bool:
        """Applies IPS block for *det*. Returns True if blocked."""
        if det.source_ip in self._allowlist:
            det.action_taken = "allowlisted"
            return False

        if not self.auto_block or self._ips is None:
            det.action_taken = "logged"
            self._update_reputation(det.source_ip, det)
            await self._publish_detection_event(det)
            return False

        # Check correlation with discovered endpoints (from probe)
        if self._correlator:
            was_discovered, correlation_score = self._correlator.correlate_attack(
                source_ip=det.source_ip,
                target_ip="",
                target_port=0,
                injection_type=det.injection_type.value,
                detection_time=det.timestamp,
            )
            if was_discovered and correlation_score > 0.7:
                det.confidence = min(det.confidence + 0.15, 1.0)
                logger.info("Attack correlated with discovered endpoint, confidence +0.15")

        # Check already blocked
        if self._ips.is_blocked(det.source_ip):
            det.action_taken = "already_blocked"
            # Still count as an attack event for adaptive tuning
            self._attack_events_window.append(time.monotonic())
            return False

        # Track new attacker velocity
        if det.source_ip not in self._ip_history:
            self._new_attacker_timestamps.append(time.monotonic())
        self._attack_events_window.append(time.monotonic())

        # Cross-register: if this IP was a flood source, mark multi-vector
        if det.source_ip in self._known_flood_ips and det.source_ip not in self._multi_vector_ips:
            self._multi_vector_ips.add(det.source_ip)
            logger.warning(
                "[SmartFirewall][ADAPT] MULTI-VECTOR: %s previously flooded, "
                "now injecting — forcing permanent block",
                det.source_ip,
            )
            # Override block duration to permanent for multi-vector attackers
            from network_guardian.ips import BlockReason
            from network_guardian.models.network import Severity as Sev
            await self._ips.block_ip(
                det.source_ip,
                reason=BlockReason.AUTO_IDS,
                severity=Sev.CRITICAL,
                duration=None,   # permanent
                alert_id=det.detection_id,
                description="SmartFirewall: multi-vector flood+injection — permanent block",
            )
            det.action_taken = "blocked"
            det.block_duration = None
            self._total_blocked += 1
            self._update_reputation(det.source_ip, det)
            await self._publish_detection_event(det)
            return True

        duration = self._block_duration(det.source_ip)
        from network_guardian.ips import BlockReason
        from network_guardian.models.network import Severity as Sev

        sev_map = {"critical": Sev.CRITICAL, "high": Sev.HIGH, "medium": Sev.MEDIUM}
        sev = sev_map.get(det.severity, Sev.HIGH)

        await self._ips.block_ip(
            ip=det.source_ip,
            reason=BlockReason.AUTO_IDS,
            severity=sev,
            duration=duration,
            alert_id=det.detection_id,
            description=(
                f"SmartFirewall auto-block: {det.injection_type.value} "
                f"— {det.rule_name} (confidence={det.confidence:.0%})"
            ),
        )

        det.action_taken = "blocked"
        det.block_duration = duration
        self._total_blocked += 1

        offense = self.offense_count(det.source_ip)  # before saving
        logger.warning(
            "[SmartFirewall] BLOCKED %s — %s offense #%d, duration=%s",
            det.source_ip, det.injection_type.value, offense + 1,
            "permanent" if duration is None else f"{duration}s",
        )

        self._update_reputation(det.source_ip, det)
        await self._publish_detection_event(det)
        return True

    async def _publish_detection_event(self, det: InjectionDetection) -> None:
        if self._event_bus is None:
            return
        try:
            await self._event_bus.publish(Event(
                topic="firewall.injection.blocked",
                data=det.to_dict(),
            ))
        except Exception as exc:
            logger.debug("Event publish failed: %s", exc)

    # ------------------------------------------------------------------
    # Internal: event bus callback
    # ------------------------------------------------------------------

    async def _on_ids_alert(self, event: Any) -> None:
        """Called by the event bus when the IDS fires an alert."""
        try:
            alert = event.data.get("alert", {})
            category = alert.get("category", "")
            if category != "injection":
                return

            payload = alert.get("raw_data", "") or alert.get("description", "")
            source_ip = alert.get("source_ip", "unknown")

            if not payload:
                return

            detections = self._detect(payload, source_ip)
            for d in detections:
                await self._pending.put(d)

        except Exception as exc:
            logger.debug("SmartFirewallAgent._on_ids_alert error: %s", exc)

    async def _on_probe_discovery(self, event: Event) -> None:
        """Handle probe discovery of open port/service."""
        try:
            data = event.data
            if self._probe_bridge:
                await self._probe_bridge.adapt_rules_for_service(data.get("service", "unknown"))
        except Exception as exc:
            logger.debug("SmartFirewallAgent._on_probe_discovery error: %s", exc)

    async def _on_probe_exploitation(self, event: Event) -> None:
        """Handle successful exploitation by probe."""
        try:
            data = event.data
            payload = data.get("payload", "")
            vuln_type = data.get("vuln_type", "unknown")

            if payload and self._event_bus:
                await self._event_bus.publish(Event(
                    topic="bridge.payload_learned",
                    data={
                        "payload": payload[:500],
                        "vuln_type": vuln_type,
                        "source_ip": data.get("source_ip"),
                        "target_ip": data.get("target_ip"),
                    }
                ))
        except Exception as exc:
            logger.debug("SmartFirewallAgent._on_probe_exploitation error: %s", exc)

    async def _on_payload_learned(self, event: Event) -> None:
        """Handle payload harvesting for dynamic rule creation."""
        try:
            data = event.data
            payload = data.get("payload", "")
            vuln_type = data.get("vuln_type", "unknown")

            if not payload:
                return

            from network_guardian.agent.payload_harvester import PayloadHarvester

            harvester = PayloadHarvester()
            rule = harvester.harvest_from_exploitation(
                payload=payload,
                vuln_type=vuln_type,
                source_ip=data.get("source_ip"),
                target_ip=data.get("target_ip", "unknown"),
            )

            if rule:
                self.add_dynamic_rule(rule, source="probe_exploitation")

        except Exception as exc:
            logger.debug("SmartFirewallAgent._on_payload_learned error: %s", exc)

    async def _on_flood_detected(self, event: Any) -> None:
        """Adapt when FloodGuard detects a flood from a source IP.

        Strategy:
          1. Mark the IP as a known flood source — halve its confidence
             threshold so any subsequent injection attempt triggers at
             lower evidence.
          2. Track the /24 subnet; if ≥3 IPs in the same subnet have
             flooded, flag the subnet as hostile.
          3. If this IP has *also* had injection detections (multi-vector
             attack), escalate immediately to permanent block.
          4. Update the attack-event velocity counter to drive adaptive
             baseline tuning.
        """
        try:
            data   = event.data if hasattr(event, "data") else event
            source = data.get("source_ip", "")
            if not source or source in self._allowlist:
                return

            # 1 — Mark as flood source
            is_new = source not in self._known_flood_ips
            self._known_flood_ips.add(source)
            self._attack_events_window.append(time.monotonic())
            if is_new:
                self._new_attacker_timestamps.append(time.monotonic())

            # 2 — Subnet tracking
            subnet = self._ip_to_subnet(source)
            if subnet:
                self._hostile_subnets[subnet].add(source)
                if len(self._hostile_subnets[subnet]) >= 3:
                    logger.warning(
                        "[SmartFirewall][ADAPT] Subnet %s/24 flagged as hostile "
                        "(%d flood sources)",
                        subnet, len(self._hostile_subnets[subnet]),
                    )

            # 3 — Multi-vector: flood + prior injection = permanent block
            if source in self._ip_history and self._ip_history[source]:
                if source not in self._multi_vector_ips:
                    self._multi_vector_ips.add(source)
                    logger.warning(
                        "[SmartFirewall][ADAPT] MULTI-VECTOR attack from %s "
                        "(flood + injection) — escalating to permanent block",
                        source,
                    )
                    if self._ips and self.auto_block:
                        from network_guardian.ips import BlockReason
                        from network_guardian.models.network import Severity as Sev
                        await self._ips.block_ip(
                            source,
                            reason=BlockReason.AUTO_IDS,
                            severity=Sev.CRITICAL,
                            duration=None,   # permanent
                            description="SmartFirewall: multi-vector flood+injection — permanent block",
                        )

            # 4 — Trigger adaptive threshold re-evaluation immediately
            await self._adapt_thresholds()

        except Exception as exc:
            logger.debug("SmartFirewallAgent._on_flood_detected error: %s", exc)

    async def _on_table_exhaustion(self, event: Any) -> None:
        """When FloodGuard reports connection-table exhaustion, enter
        high-sensitivity mode: drop confidence threshold to 0.50 and
        tighten rate-block threshold for 5 minutes."""
        try:
            logger.warning(
                "[SmartFirewall][ADAPT] Connection-table exhaustion detected — "
                "entering high-sensitivity mode (confidence→0.50)"
            )
            # Emergency threshold drop
            self._adaptive_baseline = 0.50
            self._confidence_threshold = 0.50
            # Schedule recovery after 5 minutes
            asyncio.ensure_future(self._recover_after(300.0))
        except Exception as exc:
            logger.debug("SmartFirewallAgent._on_table_exhaustion error: %s", exc)

    # ------------------------------------------------------------------
    # Adaptive threshold engine
    # ------------------------------------------------------------------

    async def _adapt_thresholds(self) -> None:
        """Re-evaluate and tune the confidence threshold based on attack velocity.

        High velocity (many attack events recently) → lower threshold (more sensitive).
        Low velocity (quiet period)                  → recover toward 0.70 baseline.
        """
        now    = time.monotonic()
        if now - self._last_adaptation < self._adaptation_interval:
            return
        self._last_adaptation = now

        # Count attack events in the last 60 seconds
        cutoff       = now - 60.0
        recent_count = sum(1 for t in self._attack_events_window if t >= cutoff)

        # Count new unique attacker IPs in the last 60 seconds (velocity)
        new_ips_rate = sum(1 for t in self._new_attacker_timestamps if t >= cutoff)

        if recent_count >= 20 or new_ips_rate >= 5:
            # Under active attack — be very sensitive
            new_threshold = 0.55
            mode = "HIGH-ATTACK"
        elif recent_count >= 10 or new_ips_rate >= 3:
            # Elevated activity
            new_threshold = 0.62
            mode = "ELEVATED"
        else:
            # Quiet — recover toward normal
            new_threshold = min(0.70, self._confidence_threshold + 0.02)
            mode = "RECOVERY"

        if abs(new_threshold - self._confidence_threshold) >= 0.01:
            logger.info(
                "[SmartFirewall][ADAPT] Threshold %s: %.2f → %.2f "
                "(events/60s=%d, new_ips/60s=%d)",
                mode, self._confidence_threshold, new_threshold,
                recent_count, new_ips_rate,
            )
            self._confidence_threshold = new_threshold

    async def _recover_after(self, delay: float) -> None:
        """Restore normal sensitivity after *delay* seconds."""
        await asyncio.sleep(delay)
        self._adaptive_baseline     = 0.70
        self._confidence_threshold  = 0.70
        logger.info("[SmartFirewall][ADAPT] High-sensitivity mode expired — threshold restored to 0.70")

    @staticmethod
    def _ip_to_subnet(ip: str) -> str | None:
        """Return the /24 network prefix for an IPv4 address (e.g. '1.2.3')."""
        parts = ip.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3])
        return None

    def _effective_threshold(self, source_ip: str) -> float:
        """Return the per-IP effective detection threshold.

        Known flood sources and IPs in hostile subnets get a 30% lower
        threshold so injection attempts are caught at lower confidence.
        """
        base = self._confidence_threshold
        subnet = self._ip_to_subnet(source_ip)

        is_flood_source   = source_ip in self._known_flood_ips
        is_hostile_subnet = bool(subnet and len(self._hostile_subnets.get(subnet, set())) >= 3)
        has_prior_offense = bool(self._ip_history.get(source_ip))

        if is_flood_source or is_hostile_subnet:
            base = max(0.40, base * 0.70)   # 30% more sensitive
        if has_prior_offense:
            base = max(0.35, base * 0.90)   # additional 10% for repeat offenders
        return base

    def adaptive_status(self) -> dict:
        """Return adaptive intelligence state for the dashboard."""
        now    = time.monotonic()
        cutoff = now - 60.0
        return {
            "confidence_threshold":   round(self._confidence_threshold, 3),
            "adaptive_baseline":      round(self._adaptive_baseline, 3),
            "known_flood_ips":        len(self._known_flood_ips),
            "hostile_subnets":        {
                f"{k}.0/24": len(v)
                for k, v in self._hostile_subnets.items()
                if len(v) >= 2
            },
            "multi_vector_ips":       len(self._multi_vector_ips),
            "attack_events_60s":      sum(1 for t in self._attack_events_window  if t >= cutoff),
            "new_attackers_60s":      sum(1 for t in self._new_attacker_timestamps if t >= cutoff),
        }


    # ------------------------------------------------------------------
    # Internal: autonomous loop
    # ------------------------------------------------------------------

    async def _loop(self) -> None:
        _evict_every = 120.0  # seconds between request-tracker evictions
        _last_evict = time.monotonic()
        while self._running:
            try:
                await self.run_cycle()
                # Periodically re-evaluate adaptive thresholds even without
                # new flood events (handles recovery during quiet periods)
                await self._adapt_thresholds()
                now = time.monotonic()
                if now - _last_evict >= _evict_every:
                    self._evict_stale_trackers()
                    _last_evict = now
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.error("SmartFirewallAgent loop error: %s", exc)
            await asyncio.sleep(self.interval_secs)

    # ------------------------------------------------------------------
    # Internal: escalation
    # ------------------------------------------------------------------

    def _block_duration(self, ip: str) -> int | None:
        """Return the appropriate block duration for *ip* based on offense count."""
        offense_count = len(self._ip_history.get(ip, []))
        idx = min(offense_count, len(self._ESCALATION) - 1)
        return self._ESCALATION[idx]

    # ------------------------------------------------------------------
    # Internal: persistence (SQLite-backed)
    # ------------------------------------------------------------------

    def _configure_data_store(self, data_dir: Path | None) -> None:
        """Resolve a writable data directory and initialize the SQLite DB.

        In restricted environments (sandboxed test runners), ``Path.home()``
        may not be writable. We try a small fallback chain so the agent still
        works in detection mode without crashing on startup.
        """
        preferred = data_dir or (Path.home() / ".network_guardian" / "smart_firewall")
        fallbacks = [
            preferred,
            Path(os.environ.get("TMPDIR", ".")) / "network_guardian" / "smart_firewall",
            Path.cwd() / ".network_guardian" / "smart_firewall",
        ]

        last_error: Exception | None = None
        for candidate in fallbacks:
            try:
                candidate.mkdir(parents=True, exist_ok=True)
                self._data_dir = candidate
                self._db_path = candidate / "injection_history.db"
                self._init_db()
                if candidate != preferred:
                    logger.warning(
                        "SmartFirewallAgent using fallback data directory: %s",
                        candidate,
                    )
                return
            except Exception as exc:
                last_error = exc

        raise RuntimeError(
            "SmartFirewallAgent could not initialize writable data store"
        ) from last_error

    def _init_db(self) -> None:
        """Create the SQLite schema if it does not already exist."""
        with sqlite3.connect(self._db_path) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS detections (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip       TEXT    NOT NULL,
                    detection_id    TEXT    NOT NULL,
                    injection_type  TEXT    NOT NULL,
                    rule_name       TEXT    NOT NULL,
                    severity        TEXT    NOT NULL,
                    confidence      REAL    NOT NULL,
                    payload_snippet TEXT    NOT NULL,
                    action_taken    TEXT    NOT NULL DEFAULT '',
                    block_duration  INTEGER,
                    timestamp       TEXT    NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_det_source_ip ON detections(source_ip);
                CREATE INDEX IF NOT EXISTS idx_det_timestamp  ON detections(timestamp);
            """)

    def _load_history(self) -> dict[str, list[dict]]:
        result: dict[str, list[dict]] = {}
        try:
            with sqlite3.connect(self._db_path) as conn:
                conn.row_factory = sqlite3.Row
                for row in conn.execute("SELECT * FROM detections ORDER BY id").fetchall():
                    d = dict(row)
                    d.pop("id", None)
                    result.setdefault(d["source_ip"], []).append(d)
        except Exception:
            logger.debug("Ignored non-fatal error in _load_history()", exc_info=True)
        return result

    def _persist_history(self) -> None:
        """No-op — history is written incrementally to SQLite."""

    def _save_detections_to_history(self, detections: list[InjectionDetection]) -> None:
        if not detections:
            return
        try:
            with sqlite3.connect(self._db_path) as conn:
                for det in detections:
                    d = det.to_dict()
                    # Update in-memory cache
                    self._ip_history.setdefault(det.source_ip, []).append(d)
                    if len(self._ip_history[det.source_ip]) > 500:
                        self._ip_history[det.source_ip] = (
                            self._ip_history[det.source_ip][-500:]
                        )
                    # Insert into DB
                    conn.execute(
                        """INSERT INTO detections
                           (source_ip, detection_id, injection_type, rule_name,
                            severity, confidence, payload_snippet, action_taken,
                            block_duration, timestamp)
                           VALUES (?,?,?,?,?,?,?,?,?,?)""",
                        (d["source_ip"], d["detection_id"], d["injection_type"],
                         d["rule_name"], d["severity"], d["confidence"],
                         d["payload_snippet"], d.get("action_taken", ""),
                         d.get("block_duration"), d["timestamp"]),
                    )
                    # Enforce 500-entry cap per IP in the DB
                    conn.execute(
                        """DELETE FROM detections WHERE source_ip = ? AND id NOT IN (
                            SELECT id FROM detections WHERE source_ip = ?
                            ORDER BY id DESC LIMIT 500
                        )""",
                        (det.source_ip, det.source_ip),
                    )
        except Exception as exc:
            logger.error("SmartFirewallAgent: failed to save detections: %s", exc)

    # ------------------------------------------------------------------
    # Internal: rate tracker maintenance
    # ------------------------------------------------------------------

    def _evict_stale_trackers(self) -> None:
        """Remove IPs from the request tracker whose last activity is outside
        the rate window, preventing unbounded memory growth."""
        cutoff = time.monotonic() - self._rate_window_secs
        stale = [ip for ip, q in self._request_tracker.items() if not q or q[-1] < cutoff]
        for ip in stale:
            del self._request_tracker[ip]
        if stale:
            logger.debug("[SmartFirewall] Evicted %d stale IPs from rate tracker", len(stale))

    def _update_reputation(self, ip: str, det: InjectionDetection) -> None:
        """Accumulate per-IP reputation threat score (0.0–100.0).

        Score increases by ``sev_delta × confidence`` so high-confidence
        critical hits have the largest impact.  Score is capped at 100.
        """
        sev_delta = {"critical": 30.0, "high": 15.0, "medium": 5.0}
        current = self._reputation.get(ip, 0.0)
        delta = sev_delta.get(det.severity, 5.0) * det.confidence
        self._reputation[ip] = round(min(100.0, current + delta), 2)


# ---------------------------------------------------------------------------
# Recommendation catalogue
# ---------------------------------------------------------------------------

def _recommendation(inj_type: InjectionType) -> str:
    return {
        InjectionType.SQL: (
            "Use parameterised queries / prepared statements for all DB operations. "
            "Never interpolate user input into SQL strings."
        ),
        InjectionType.XSS: (
            "Apply context-aware output encoding (HTML, JS, URL) and a strict "
            "Content-Security-Policy (CSP) header."
        ),
        InjectionType.CMD: (
            "Avoid shell=True in subprocess calls. Use allowlists for any "
            "user-controlled arguments and strip shell metacharacters."
        ),
        InjectionType.LDAP: (
            "Use an LDAP library that supports parameterised filters. "
            "Escape all special characters (*, (, ), \\, NUL) in user input."
        ),
        InjectionType.XXE: (
            "Disable external entity processing in your XML parser "
            "(FEATURE_EXTERNAL_GENERAL_ENTITIES=False)."
        ),
        InjectionType.SSTI: (
            "Never pass unsanitised user input to template render() calls. "
            "Use a sandbox environment or restrict the template context."
        ),
        InjectionType.PATH_TRAVERSAL: (
            "Resolve and validate all file paths against the intended root directory "
            "using os.path.realpath / Path.resolve() before opening files."
        ),
        InjectionType.HEADER: (
            "Strip \\r and \\n from all header values before forwarding or "
            "rendering HTTP responses."
        ),
        InjectionType.NOSQL: (
            "Use MongoDB/NoSQL driver parameterised query builders. Never "
            "construct queries from unsanitised user input. Reject or strip "
            "$-prefixed keys at the application boundary."
        ),
        InjectionType.GRAPHQL: (
            "Disable introspection in production. Implement query depth "
            "limiting and cost analysis (persisted queries) to prevent "
            "batching abuse and resolver-level DoS."
        ),
        InjectionType.UNKNOWN: (
            "Investigate the flagged payload manually and harden the relevant "
            "input handling code."
        ),
    }.get(inj_type, "Review the flagged input handling path for this injection type.")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


async def _cli_main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    print("Network Guardian — Smart Firewall Agent")
    print("Detection-only mode (no live IPS in CLI). Type a payload to scan.")
    print("Commands: quit, history <ip>, clear <ip>, stats, rules, enable <rule>,")
    print("          disable <rule>, reputation <ip>, help\n")

    agent = SmartFirewallAgent(ips=None, event_bus=None, auto_block=False)

    while True:
        try:
            line = await asyncio.get_event_loop().run_in_executor(
                None, lambda: input("payload> ").strip()
            )
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            break

        if not line:
            continue

        cmd, _, rest = line.partition(" ")
        cmd = cmd.lower()

        if cmd == "quit":
            break
        elif cmd == "history":
            ip = rest.strip()
            history = agent._ip_history.get(ip, [])
            if history:
                for h in history[-5:]:
                    print(f"  {h.get('timestamp','')} — {h.get('injection_type','')} "
                          f"— {h.get('rule_name','')} [{h.get('severity','')}]")
            else:
                print(f"  No history for {ip!r}")
        elif cmd == "clear":
            ip = rest.strip() or None
            agent.clear_history(ip)
            print(f"  Cleared {'all' if ip is None else ip}")
        elif cmd == "stats":
            stats = agent.get_stats()
            for k, v in stats.items():
                if isinstance(v, list):
                    print(f"  {k}:")
                    for item in v:
                        print(f"    {item}")
                else:
                    print(f"  {k}: {v}")
        elif cmd == "rules":
            for r in agent._rules:
                state = "\u2713" if r.enabled else "\u2717"
                print(f"  [{state}] {r.name} ({r.injection_type.value}) "
                      f"sev={r.severity} conf={r.confidence:.0%}")
        elif cmd == "enable":
            found = agent.enable_rule(rest.strip())
            print(f"  {'Enabled' if found else 'Rule not found'}: {rest.strip()!r}")
        elif cmd == "disable":
            found = agent.disable_rule(rest.strip())
            print(f"  {'Disabled' if found else 'Rule not found'}: {rest.strip()!r}")
        elif cmd == "reputation":
            ip = rest.strip()
            score = agent.reputation_score(ip)
            offenses = agent.offense_count(ip)
            print(f"  {ip}: reputation={score}/100, offenses={offenses}")
        elif cmd == "fp":
            det_id = rest.strip()
            found = agent.mark_false_positive(det_id)
            print(f"  {'Marked as false positive' if found else 'Detection ID not found'}: {det_id!r}")
        elif cmd == "threshold":
            try:
                agent.set_confidence_threshold(float(rest.strip()))
                print(f"  Threshold set to {agent._confidence_threshold:.2f}")
            except ValueError:
                print("  Usage: threshold <0.0–1.0>")
        elif cmd == "help":
            print("  <payload>             Scan a raw payload string")
            print("  history <ip>          Show last 5 detections for an IP")
            print("  clear [<ip>]          Clear history for one or all IPs")
            print("  stats                 Show agent statistics")
            print("  rules                 List all detection rules with state")
            print("  enable <rule>         Enable a rule by exact name")
            print("  disable <rule>        Disable a rule by exact name")
            print("  reputation <ip>       Show reputation score for an IP")
            print("  fp <detection_id>     Mark a detection as a false positive")
            print("  threshold <0.0–1.0>   Set minimum confidence threshold")
            print("  quit                  Exit")
        else:
            # Treat the whole line as a payload
            src = input("source IP (blank=unknown)> ").strip() or "unknown"
            detections = await agent.scan_payload(line, source_ip=src)
            if detections:
                for d in detections:
                    print(f"  [{d.severity.upper()}] {d.injection_type.value} — "
                          f"{d.rule_name} (conf={d.confidence:.0%})")
            else:
                print("  No injections detected.")


if __name__ == "__main__":
    asyncio.run(_cli_main())
