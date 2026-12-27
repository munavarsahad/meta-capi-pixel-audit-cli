#!/usr/bin/env python3
"""meta-capi-pixel-audit-cli

Audit Meta Pixel (browser) and Conversions API (server) event payloads for
event_id deduplication, customer-information (Event Match Quality) parameter
coverage, UTM hygiene, and eCommerce Purchase consistency.

Zero external dependencies. Python 3.9+.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlsplit

__version__ = "1.0.0"

ERROR = "error"
WARNING = "warning"
INFO = "info"

# Standard Meta Pixel / Conversions API event names (case-sensitive).
STANDARD_EVENTS = {
    "PageView", "ViewContent", "Search", "AddToCart", "AddToWishlist",
    "InitiateCheckout", "AddPaymentInfo", "Purchase", "Lead",
    "CompleteRegistration", "Contact", "CustomizeProduct", "Donate",
    "FindLocation", "Schedule", "StartTrial", "SubmitApplication", "Subscribe",
}
# Events that are normally sent from both the browser and the server.
DEDUP_EVENTS = {
    "ViewContent", "Search", "AddToCart", "AddToWishlist", "InitiateCheckout",
    "AddPaymentInfo", "Purchase", "Lead", "CompleteRegistration", "Contact",
    "Subscribe", "StartTrial",
}
PURCHASE_LIKE = {"Purchase", "Subscribe", "StartTrial", "Donate"}

# Customer information parameters. Meta expects these hashed with SHA-256
# after normalisation (external_id is recommended to be hashed).
HASHED_PARAMS = ("em", "ph", "fn", "ln", "ge", "db", "ct", "st", "zp", "country", "external_id")
PLAIN_PARAMS = ("client_ip_address", "client_user_agent", "fbp", "fbc")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
FBP_RE = re.compile(r"^fb\.\d\.\d{10,}\.\d+$")
FBC_RE = re.compile(r"^fb\.\d\.\d{10,}\..+$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
UTM_KEYS = ("utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id")
DEDUP_WINDOW_SECONDS = 48 * 3600
_CANONICAL = {n.lower(): n for n in STANDARD_EVENTS}


@dataclass
class Finding:
    severity: str
    code: str
    message: str
    channel: str = ""
    event: str = ""

    def ref(self) -> str:
        parts = [p for p in (self.channel, self.event) if p]
        return " ".join(parts)


@dataclass
class Event:
    channel: str  # "pixel" or "capi"
    index: int
    raw: dict

    @property
    def raw_name(self) -> str:
        v = self.raw.get("event_name", self.raw.get("event", ""))
        return str(v) if v is not None else ""

    @property
    def name(self) -> str:
        """Event name exactly as sent. Meta matches deduplication on this exact string."""
        return self.raw_name

    @property
    def kind(self) -> str:
        """Event name with standard events mapped to canonical case, for rule selection."""
        v = self.raw_name
        return _CANONICAL.get(v.lower(), v)

    @property
    def event_id(self) -> str:
        for k in ("event_id", "eventID", "eventId"):
            v = self.raw.get(k)
            if v not in (None, ""):
                return str(v)
        cd = self.custom
        for k in ("event_id", "eventID"):
            v = cd.get(k)
            if v not in (None, ""):
                return str(v)
        return ""

    @property
    def custom(self) -> dict:
        cd = self.raw.get("custom_data")
        return cd if isinstance(cd, dict) else {}

    @property
    def user(self) -> dict:
        ud = self.raw.get("user_data")
        return ud if isinstance(ud, dict) else {}

    def custom_get(self, key: str) -> Any:
        if key in self.custom:
            return self.custom[key]
        return self.raw.get(key)

    @property
    def label(self) -> str:
        eid = self.event_id or "no-event_id"
        return f"{self.name or 'unnamed'}#{self.index} ({eid})"


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _channel_of(obj: dict, default: str) -> str:
    for k in ("channel", "source", "_channel"):
        v = obj.get(k)
        if isinstance(v, str):
            lv = v.strip().lower()
            if lv in ("pixel", "browser", "client", "web"):
                return "pixel"
            if lv in ("capi", "server", "conversions_api", "conversions-api"):
                return "capi"
    return default


def load_events(payload: Any, default_channel: str = "capi") -> list[Event]:
    """Normalise supported input shapes into a list of Event objects.

    Supported shapes:
      * {"pixel": [...], "capi": [...]}  (optionally "server"/"browser" keys)
      * {"data": [...]}                  (a Conversions API request body)
      * [ {...}, {...} ]                 (each item may carry "channel")
      * a single event object
    """
    events: list[Event] = []

    def add(items: Iterable, channel: str) -> None:
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Every event must be a JSON object")
            events.append(Event(_channel_of(item, channel), len(events), item))

    if isinstance(payload, dict):
        keys = {k.lower() for k in payload}
        if keys & {"pixel", "browser", "capi", "server"}:
            for k, v in payload.items():
                lk = k.lower()
                if lk in ("pixel", "browser"):
                    add(_as_list(v), "pixel")
                elif lk in ("capi", "server"):
                    add(_as_list(v), "capi")
        elif "data" in payload and isinstance(payload["data"], list):
            add(payload["data"], _channel_of(payload, default_channel))
        elif "events" in payload and isinstance(payload["events"], list):
            add(payload["events"], _channel_of(payload, default_channel))
        else:
            add([payload], default_channel)
    elif isinstance(payload, list):
        add(payload, default_channel)
    else:
        raise ValueError("Input must be a JSON object or array")
    return events


def parse_text(text: str, default_channel: str = "capi") -> list[Event]:
    """Parse JSON, or JSON Lines (one event object per line)."""
    text = text.strip()
    if not text:
        return []
    try:
        return load_events(json.loads(text), default_channel)
    except json.JSONDecodeError:
        items = []
        for n, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Line {n} is not valid JSON: {exc}") from exc
        return load_events(items, default_channel)


def _num(v: Any) -> float | None:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        s = v.strip().replace(",", "")
        try:
            return float(s)
        except ValueError:
            return None
    return None


def _content_ids(ev: Event) -> set[str]:
    ids = {str(x) for x in _as_list(ev.custom_get("content_ids")) if x not in (None, "")}
    for c in _as_list(ev.custom_get("contents")):
        if isinstance(c, dict) and c.get("id") not in (None, ""):
            ids.add(str(c["id"]))
    return ids


def _order_id(ev: Event) -> str:
    for k in ("order_id", "orderId", "transaction_id"):
        v = ev.custom_get(k)
        if v not in (None, ""):
            return str(v)
    return ""


class Auditor:
    def __init__(self, currencies: Iterable[str] | None = None):
        self.currencies = {c.strip().upper() for c in currencies} if currencies else None
        self.findings: list[Finding] = []

    def add(self, severity: str, code: str, message: str, ev: Event | None = None, channel: str = "") -> None:
        self.findings.append(Finding(severity, code, message, ev.channel if ev else channel, ev.label if ev else ""))

    # ---------- per-event checks ----------
    def check_names(self, ev: Event) -> None:
        name = ev.raw_name
        if not name:
            self.add(ERROR, "EVENT_NAME_MISSING", "event_name is missing", ev)
            return
        if name not in STANDARD_EVENTS:
            lower = {s.lower(): s for s in STANDARD_EVENTS}
            if name.lower() in lower:
                self.add(WARNING, "EVENT_NAME_CASE",
                         f"event_name '{name}' differs in case from standard event '{lower[name.lower()]}'; "
                         "deduplication matches on event_name, so both channels must use the same spelling", ev)
            else:
                self.add(INFO, "EVENT_NAME_CUSTOM", f"'{name}' is not a standard event (treated as a custom event)", ev)

    def check_event_id(self, ev: Event) -> None:
        eid = ev.event_id
        if not eid:
            if ev.kind in DEDUP_EVENTS:
                self.add(ERROR, "EVENT_ID_MISSING",
                         "event_id is missing; without a shared event_id the browser and server copies "
                         "of this event cannot be deduplicated", ev)
            return
        if eid != eid.strip() or " " in eid:
            self.add(WARNING, "EVENT_ID_WHITESPACE", "event_id contains whitespace", ev)
        if eid.lower() in {"undefined", "null", "none", "nan", "[object object]"}:
            self.add(ERROR, "EVENT_ID_PLACEHOLDER", f"event_id is the placeholder value '{eid}'", ev)
        if len(eid) < 6:
            self.add(WARNING, "EVENT_ID_SHORT", "event_id is very short and may collide between different events", ev)

    def check_time(self, ev: Event) -> None:
        t = ev.raw.get("event_time")
        if t in (None, ""):
            if ev.channel == "capi":
                self.add(ERROR, "EVENT_TIME_MISSING", "event_time is required for Conversions API events", ev)
            return
        n = _num(t)
        if n is None:
            self.add(ERROR, "EVENT_TIME_INVALID", f"event_time '{t}' is not a number", ev)
        elif n > 1e11:
            self.add(ERROR, "EVENT_TIME_MILLISECONDS", "event_time looks like milliseconds; Meta expects Unix seconds", ev)

    def check_action_source(self, ev: Event) -> None:
        if ev.channel != "capi":
            return
        src = ev.raw.get("action_source")
        if not src:
            self.add(ERROR, "ACTION_SOURCE_MISSING", "action_source is required for Conversions API events", ev)
        elif src == "website" and not ev.raw.get("event_source_url"):
            self.add(WARNING, "SOURCE_URL_MISSING", "event_source_url is recommended when action_source is 'website'", ev)

    def check_user_data(self, ev: Event) -> dict:
        ud = ev.user
        present = []
        if ev.channel == "pixel" and not ud:
            return {"present": present}
        if not ud:
            self.add(ERROR if ev.kind in DEDUP_EVENTS else WARNING, "USER_DATA_MISSING",
                     "user_data is missing; the event carries no customer information for matching", ev)
            if ev.channel == "capi":
                self.add(WARNING, "EMQ_NO_EMAIL_OR_PHONE",
                         "neither em nor ph is present; these are the strongest matching parameters", ev)
            return {"present": present}
        for p in HASHED_PARAMS + PLAIN_PARAMS:
            vals = [v for v in _as_list(ud.get(p)) if v not in (None, "")]
            if not vals:
                continue
            present.append(p)
            if p in HASHED_PARAMS:
                for v in vals:
                    s = str(v)
                    if SHA256_RE.match(s):
                        continue
                    if re.fullmatch(r"[0-9A-Fa-f]{64}", s):
                        self.add(WARNING, "HASH_UPPERCASE", f"{p} is hashed but uses uppercase hex; normalise to lowercase", ev)
                    elif p == "external_id":
                        self.add(INFO, "EXTERNAL_ID_UNHASHED", "external_id is not SHA-256 hashed (hashing is recommended)", ev)
                    else:
                        self.add(ERROR, "PII_NOT_HASHED",
                                 f"{p} does not look like a lowercase SHA-256 hash; normalise and hash it before sending", ev)
            if p == "em":
                for v in vals:
                    if "@" in str(v):
                        self.add(ERROR, "EMAIL_PLAINTEXT", "em contains a plain email address", ev)
            if p == "ph":
                for v in vals:
                    s = str(v)
                    if not re.fullmatch(r"[0-9a-fA-F]{64}", s) and s.startswith(("+", "00")):
                        self.add(WARNING, "PHONE_FORMAT", "ph looks unnormalised (leading + or 00); use digits with country code", ev)
            if p == "fbp":
                for v in vals:
                    if not FBP_RE.match(str(v)):
                        self.add(WARNING, "FBP_FORMAT", "fbp does not match the expected fb.<subdomainIndex>.<creationTime>.<random> format", ev)
            if p == "fbc":
                for v in vals:
                    if not FBC_RE.match(str(v)):
                        self.add(WARNING, "FBC_FORMAT", "fbc does not match the expected fb.<subdomainIndex>.<creationTime>.<fbclid> format", ev)
            if p == "country":
                for v in vals:
                    s = str(v)
                    if not SHA256_RE.match(s.lower()) and not re.fullmatch(r"[a-z]{2}", s):
                        self.add(WARNING, "COUNTRY_FORMAT", "country should be a lowercase ISO 3166-1 alpha-2 code (for example 'ae') before hashing", ev)
        if ev.channel == "capi":
            if "em" not in present and "ph" not in present:
                self.add(WARNING, "EMQ_NO_EMAIL_OR_PHONE", "neither em nor ph is present; these are the strongest matching parameters", ev)
            if "client_ip_address" not in present or "client_user_agent" not in present:
                self.add(WARNING, "EMQ_NO_IP_OR_UA", "client_ip_address and client_user_agent should both be sent with website events", ev)
            if "fbp" not in present and "fbc" not in present:
                self.add(INFO, "EMQ_NO_FBP_FBC", "neither fbp nor fbc is present; pass the _fbp/_fbc cookie values when available", ev)
            if len(present) < 4:
                self.add(WARNING, "EMQ_LOW_COVERAGE", f"only {len(present)} customer information parameter(s) present: {', '.join(present) or 'none'}", ev)
        return {"present": present}

    def check_utm(self, ev: Event) -> None:
        url = ev.raw.get("event_source_url")
        if not isinstance(url, str) or not url:
            return
        parts = urlsplit(url)
        if parts.scheme and parts.scheme != "https":
            self.add(WARNING, "URL_NOT_HTTPS", f"event_source_url uses '{parts.scheme}' instead of https", ev)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        keys = [k for k, _ in pairs]
        for k in keys:
            if k.lower().startswith("utm_") and k != k.lower():
                self.add(WARNING, "UTM_KEY_CASE", f"query key '{k}' is not lowercase; analytics tools treat utm keys as case-sensitive", ev)
        lower_keys = [k.lower() for k in keys]
        for k, c in Counter(lower_keys).items():
            if k in UTM_KEYS and c > 1:
                self.add(WARNING, "UTM_DUPLICATE_KEY", f"'{k}' appears {c} times in event_source_url", ev)
        values = {k.lower(): v for k, v in pairs}
        for k in UTM_KEYS:
            if k in values:
                v = values[k]
                if v == "":
                    self.add(WARNING, "UTM_EMPTY", f"'{k}' is present but empty", ev)
                elif v != v.strip() or " " in v:
                    self.add(WARNING, "UTM_SPACES", f"'{k}' value '{v}' contains spaces; use hyphens or underscores", ev)
                elif k in ("utm_source", "utm_medium") and v != v.lower():
                    self.add(WARNING, "UTM_VALUE_CASE", f"'{k}' value '{v}' is not lowercase; mixed case splits reports", ev)
        if "utm_source" in values and "utm_medium" not in values:
            self.add(INFO, "UTM_MEDIUM_MISSING", "utm_source is present but utm_medium is missing", ev)
        if "fbclid" in lower_keys and ev.channel == "capi":
            fbc = [v for v in _as_list(ev.user.get("fbc")) if v]
            if not fbc:
                self.add(INFO, "FBCLID_WITHOUT_FBC", "event_source_url has fbclid but user_data.fbc is missing", ev)

    def check_purchase(self, ev: Event) -> None:
        if ev.kind not in PURCHASE_LIKE:
            return
        value = ev.custom_get("value")
        currency = ev.custom_get("currency")
        if value in (None, ""):
            self.add(ERROR, "PURCHASE_VALUE_MISSING", f"{ev.name} has no value", ev)
        else:
            n = _num(value)
            if n is None:
                self.add(ERROR, "PURCHASE_VALUE_INVALID", f"value '{value}' is not numeric", ev)
            elif n <= 0:
                self.add(ERROR, "PURCHASE_VALUE_ZERO", f"value is {value}; purchases should carry the order total", ev)
            elif isinstance(value, str):
                self.add(INFO, "PURCHASE_VALUE_STRING", "value is sent as a string; a number is preferred", ev)
        if currency in (None, ""):
            self.add(ERROR, "PURCHASE_CURRENCY_MISSING", f"{ev.name} has no currency", ev)
        else:
            c = str(currency)
            if not CURRENCY_RE.match(c):
                if CURRENCY_RE.match(c.upper()):
                    self.add(WARNING, "PURCHASE_CURRENCY_CASE", f"currency '{c}' should be uppercase ISO 4217 (for example AED)", ev)
                else:
                    self.add(ERROR, "PURCHASE_CURRENCY_INVALID", f"currency '{c}' is not a 3-letter ISO 4217 code", ev)
            if self.currencies and c.upper() not in self.currencies:
                self.add(WARNING, "PURCHASE_CURRENCY_UNEXPECTED",
                         f"currency '{c}' is not in the expected set {', '.join(sorted(self.currencies))}", ev)
        if ev.kind == "Purchase":
            if not _content_ids(ev):
                self.add(WARNING, "PURCHASE_CONTENT_IDS_MISSING", "Purchase has no content_ids or contents; catalog matching and dynamic ads need product IDs", ev)
            if not _order_id(ev):
                self.add(INFO, "PURCHASE_ORDER_ID_MISSING", "Purchase has no order_id; adding it makes reconciliation with store orders easier", ev)
            contents = [c for c in _as_list(ev.custom_get("contents")) if isinstance(c, dict)]
            num_items = _num(ev.custom_get("num_items"))
            if contents and num_items is not None:
                qty = sum(_num(c.get("quantity")) or 0 for c in contents)
                if qty and qty != num_items:
                    self.add(WARNING, "PURCHASE_NUM_ITEMS_MISMATCH", f"num_items is {num_items:g} but contents quantities add up to {qty:g}", ev)

    # ---------- cross-event checks ----------
    def check_duplicates_within_channel(self, events: list[Event]) -> None:
        groups: dict[tuple, list[Event]] = defaultdict(list)
        for ev in events:
            if ev.event_id:
                groups[(ev.channel, ev.name, ev.event_id)].append(ev)
        for (channel, name, eid), evs in groups.items():
            if len(evs) > 1:
                self.add(ERROR, "DUPLICATE_EVENT_IN_CHANNEL",
                         f"{len(evs)} '{name}' events on the {channel} channel share event_id '{eid}'", evs[0])

        by_id: dict[str, set[str]] = defaultdict(set)
        for ev in events:
            if ev.event_id and ev.name:
                by_id[ev.event_id].add(ev.name)
        for eid, names in by_id.items():
            if len(names) > 1:
                self.add(WARNING, "EVENT_ID_REUSED_ACROSS_NAMES",
                         f"event_id '{eid}' is used for different event names: {', '.join(sorted(names))}")

        orders: dict[tuple, list[Event]] = defaultdict(list)
        for ev in events:
            if ev.kind == "Purchase" and _order_id(ev):
                orders[(ev.channel, _order_id(ev))].append(ev)
        for (channel, oid), evs in orders.items():
            ids = {e.event_id for e in evs}
            if len(evs) > 1 and len(ids) > 1:
                self.add(ERROR, "PURCHASE_ORDER_SENT_TWICE",
                         f"order_id '{oid}' appears in {len(evs)} Purchase events on the {channel} channel with different event_ids; "
                         "this can double count revenue", evs[0])

    def check_dedup_pairs(self, events: list[Event]) -> dict:
        pixel = [e for e in events if e.channel == "pixel"]
        capi = [e for e in events if e.channel == "capi"]
        stats = {"paired": 0, "pixel_only": 0, "capi_only": 0, "dedup_failures": 0}
        if not pixel or not capi:
            if events:
                only = "pixel" if pixel else "capi"
                self.add(INFO, "SINGLE_CHANNEL_INPUT",
                         f"only {only} events were provided; deduplication pairing needs both browser and server events", channel=only)
            return stats

        capi_by_key: dict[tuple, list[Event]] = defaultdict(list)
        for e in capi:
            if e.event_id:
                capi_by_key[(e.name, e.event_id)].append(e)
        capi_by_id: dict[str, list[Event]] = defaultdict(list)
        for e in capi:
            if e.event_id:
                capi_by_id[e.event_id].append(e)
        capi_purchase_by_order: dict[str, list[Event]] = defaultdict(list)
        for e in capi:
            if e.kind == "Purchase" and _order_id(e):
                capi_purchase_by_order[_order_id(e)].append(e)

        matched_capi: set[int] = set()
        for p in pixel:
            if not p.event_id:
                continue
            pair = capi_by_key.get((p.name, p.event_id))
            if pair:
                stats["paired"] += 1
                for c in pair:
                    matched_capi.add(c.index)
                    self.compare_pair(p, c)
                continue
            # Same id, different name (often a case or naming mismatch)
            others = [c for c in capi_by_id.get(p.event_id, []) if c.name != p.name]
            if others:
                stats["dedup_failures"] += 1
                self.add(ERROR, "DEDUP_NAME_MISMATCH",
                         f"event_id '{p.event_id}' is '{p.name}' on the pixel but '{others[0].name}' on the server; "
                         "Meta deduplicates on event_name + event_id, so both copies will be counted", p)
                for c in others:
                    matched_capi.add(c.index)
                continue
            # Same order, different event ids
            oid = _order_id(p)
            if p.kind == "Purchase" and oid and capi_purchase_by_order.get(oid):
                c = capi_purchase_by_order[oid][0]
                if c.event_id != p.event_id:
                    stats["dedup_failures"] += 1
                    self.add(ERROR, "DEDUP_EVENT_ID_MISMATCH",
                             f"Purchase for order_id '{oid}' uses event_id '{p.event_id}' on the pixel but "
                             f"'{c.event_id or 'none'}' on the server; the purchase will be counted twice", p)
                    matched_capi.add(c.index)
                    self.compare_pair(p, c, check_ids=False)
                    continue
            if p.kind in DEDUP_EVENTS:
                stats["pixel_only"] += 1
                self.add(WARNING, "PIXEL_EVENT_WITHOUT_SERVER",
                         f"no server event shares this event_name and event_id", p)

        for c in capi:
            if c.index in matched_capi or c.kind not in DEDUP_EVENTS:
                continue
            if any(p.name == c.name and p.event_id == c.event_id and c.event_id for p in pixel):
                continue
            stats["capi_only"] += 1
            self.add(INFO, "SERVER_EVENT_WITHOUT_PIXEL", "no browser event shares this event_name and event_id", c)
        return stats

    def compare_pair(self, p: Event, c: Event, check_ids: bool = True) -> None:
        tp, tc = _num(p.raw.get("event_time")), _num(c.raw.get("event_time"))
        if tp and tc and tp < 1e11 and tc < 1e11 and abs(tp - tc) > DEDUP_WINDOW_SECONDS:
            self.add(WARNING, "DEDUP_OUTSIDE_WINDOW",
                     "browser and server copies are more than 48 hours apart; deduplication may not apply", p)
        if p.kind not in PURCHASE_LIKE:
            return
        vp, vc = _num(p.custom_get("value")), _num(c.custom_get("value"))
        if vp is not None and vc is not None and abs(vp - vc) > 0.01:
            self.add(ERROR, "PAIR_VALUE_MISMATCH", f"value is {vp:g} on the pixel but {vc:g} on the server", p)
        cp, cc = p.custom_get("currency"), c.custom_get("currency")
        if cp and cc and str(cp).upper() != str(cc).upper():
            self.add(ERROR, "PAIR_CURRENCY_MISMATCH", f"currency is '{cp}' on the pixel but '{cc}' on the server", p)
        op, oc = _order_id(p), _order_id(c)
        if op and oc and op != oc:
            self.add(ERROR, "PAIR_ORDER_ID_MISMATCH", f"order_id is '{op}' on the pixel but '{oc}' on the server", p)
        ip, ic = _content_ids(p), _content_ids(c)
        if ip and ic and ip != ic:
            self.add(WARNING, "PAIR_CONTENT_IDS_MISMATCH",
                     f"content_ids differ between pixel ({', '.join(sorted(ip))}) and server ({', '.join(sorted(ic))})", p)

    def run(self, events: list[Event]) -> dict:
        coverage: Counter = Counter()
        capi_count = 0
        for ev in events:
            self.check_names(ev)
            self.check_event_id(ev)
            self.check_time(ev)
            self.check_action_source(ev)
            res = self.check_user_data(ev)
            if ev.channel == "capi":
                capi_count += 1
                coverage.update(res["present"])
            self.check_utm(ev)
            self.check_purchase(ev)
        self.check_duplicates_within_channel(events)
        dedup = self.check_dedup_pairs(events)
        counts = Counter(f.severity for f in self.findings)
        return {
            "version": __version__,
            "events": {
                "total": len(events),
                "pixel": sum(1 for e in events if e.channel == "pixel"),
                "capi": capi_count,
            },
            "deduplication": dedup,
            "capi_parameter_coverage": {
                p: {"events_with_parameter": coverage.get(p, 0), "capi_events": capi_count}
                for p in HASHED_PARAMS + PLAIN_PARAMS
            },
            "summary": {
                "errors": counts.get(ERROR, 0),
                "warnings": counts.get(WARNING, 0),
                "info": counts.get(INFO, 0),
            },
            "findings": [asdict(f) for f in self.findings],
        }


def audit(events: list[Event], currencies: Iterable[str] | None = None) -> dict:
    return Auditor(currencies).run(events)


def format_text(report: dict) -> str:
    lines = []
    ev = report["events"]
    lines.append(f"Events: {ev['total']} total ({ev['pixel']} pixel, {ev['capi']} Conversions API)")
    d = report["deduplication"]
    lines.append(f"Deduplication: {d['paired']} paired, {d['dedup_failures']} mismatched, "
                 f"{d['pixel_only']} pixel-only, {d['capi_only']} server-only")
    if ev["capi"]:
        cov = report["capi_parameter_coverage"]
        shown = [f"{p} {v['events_with_parameter']}/{v['capi_events']}" for p, v in cov.items()]
        lines.append("Server parameter coverage: " + ", ".join(shown))
    order = {ERROR: 0, WARNING: 1, INFO: 2}
    for f in sorted(report["findings"], key=lambda f: order[f["severity"]]):
        ref = " ".join(x for x in (f["channel"], f["event"]) if x)
        lines.append(f"[{f['severity'].upper()}] {f['code']}: {f['message']}" + (f"  <- {ref}" if ref else ""))
    s = report["summary"]
    lines.append(f"Summary: {s['errors']} error(s), {s['warnings']} warning(s), {s['info']} info")
    return "\n".join(lines)


def sha256_normalised(value: str, kind: str = "em") -> str:
    """Helper: normalise and hash a customer information value the way Meta expects."""
    v = value.strip().lower()
    if kind == "ph":
        v = re.sub(r"\D", "", v).lstrip("0")
    return hashlib.sha256(v.encode("utf-8")).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="meta-capi-audit",
        description="Audit Meta Pixel and Conversions API event payloads for deduplication, "
                    "customer information coverage, UTM hygiene, and Purchase consistency.",
    )
    parser.add_argument("files", nargs="*", help="JSON or JSON Lines files. Use '-' or omit to read stdin.")
    parser.add_argument("--pixel", action="append", default=[], help="file containing browser (Pixel) events; can be repeated")
    parser.add_argument("--capi", action="append", default=[], help="file containing server (Conversions API) events; can be repeated")
    parser.add_argument("--currencies", help="comma-separated expected ISO 4217 currencies, e.g. AED,SAR")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--strict", action="store_true", help="exit with code 1 on warnings as well as errors")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    events: list[Event] = []
    try:
        files = args.files or ([] if (args.pixel or args.capi) else ["-"])
        for path in files:
            text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
            events.extend(parse_text(text))
        for path in args.pixel:
            for e in parse_text(open(path, encoding="utf-8").read(), "pixel"):
                e.channel = "pixel" if not _has_channel(e.raw) else e.channel
                events.append(e)
        for path in args.capi:
            for e in parse_text(open(path, encoding="utf-8").read(), "capi"):
                e.channel = "capi" if not _has_channel(e.raw) else e.channel
                events.append(e)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for i, e in enumerate(events):
        e.index = i

    currencies = args.currencies.split(",") if args.currencies else None
    report = audit(events, currencies)
    print(json.dumps(report, indent=2) if args.json else format_text(report))
    if report["summary"]["errors"]:
        return 1
    if args.strict and report["summary"]["warnings"]:
        return 1
    return 0


def _has_channel(raw: dict) -> bool:
    return any(isinstance(raw.get(k), str) for k in ("channel", "source", "_channel"))


if __name__ == "__main__":
    sys.exit(main())
