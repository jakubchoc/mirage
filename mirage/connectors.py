"""Read a real server's access log into MIRAGE's normalized request stream.

MIRAGE judges one shape of record — {ts, path, status, method, src, ua} — but
every server writes its log differently. A connector is just a line parser that
translates one format into that shape; everything downstream (clustering,
detection, response) is untouched. The formats here cover the common ground:

    nginx   the combined log format (also Apache combined) — plain text
    caddy   Caddy's structured JSON access log
    json    a permissive JSON mapper — bring your own field names
    jsonl   MIRAGE's own native line (handled in ingest.py, the default)

Two notes that decide whether this works in production:

- src is the grouping key. In live traffic many visitors interleave request by
  request, so the behavioral segmenter needs candidate sessions to work within;
  we form them by client IP (or a session cookie). The IP only GROUPS — the
  verdict still reads behavior alone, never identity. Behind a CDN/proxy the log
  must carry the REAL client IP (nginx: put $http_cf_connecting_ip or the first
  $http_x_forwarded_for hop where $remote_addr sits; Caddy records remote_ip),
  or every visitor collapses into one group.
- a line that cannot yield a timestamp and a path is skipped, not fatal — a live
  log is read mid-write.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from .ingest import Parser, Record

# Which record field each grouping choice reads. ip groups by client address,
# cookie by a logged session id; none disables grouping (pure behavioral
# segmentation, right for non-concurrent/batch traffic).
GROUP_FIELDS = {"ip": "src", "cookie": "session", "none": None}

_NGINX_LINE = re.compile(
    r'(?P<src>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<uri>\S+)[^"]*" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)
_NGINX_TIME = re.compile(r"(\d+)/(\w+)/(\d+):(\d+):(\d+):(\d+) ([+-]\d{4})")
_MONTHS = {month: index for index, month in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


def parser(fmt: str) -> Parser:
    """Return the line parser for a format name; None falls back to native JSONL."""
    parsers = {"nginx": _parse_nginx, "caddy": _parse_caddy, "json": _parse_generic_json}
    return parsers.get(fmt)


def group_field(choice: str) -> str | None:
    """Map a --group-by choice to the record field it partitions on."""
    return GROUP_FIELDS.get(choice)


def _parse_nginx(line: str) -> Record | None:
    match = _NGINX_LINE.match(line.strip())
    if match is None:
        return None
    timestamp = _nginx_time(match["time"])
    if timestamp is None:
        return None
    return {
        "ts": timestamp,
        "src": match["src"],
        "method": match["method"],
        "path": match["uri"],
        "status": int(match["status"]),
        "ua": match["ua"],
    }


def _parse_caddy(line: str) -> Record | None:
    record = _load_json(line)
    if record is None:
        return None
    request = record.get("request", {})
    path = request.get("uri") or request.get("url")
    timestamp = _to_epoch(record.get("ts"))
    if not path or timestamp is None:
        return None
    return {
        "ts": timestamp,
        "src": _strip_port(request.get("remote_ip") or request.get("remote_addr", "")),
        "method": request.get("method", "GET"),
        "path": path,
        "status": _as_int(record.get("status")),
        "ua": _header(request, "User-Agent"),
    }


# Field names seen across the common JSON access logs, most specific first.
_GENERIC_FIELDS = {
    "ts": ("ts", "time", "timestamp", "@timestamp"),
    "path": ("path", "uri", "url", "request_uri", "cs-uri-stem"),
    "status": ("status", "status_code", "response_status", "sc-status"),
    "method": ("method", "request_method", "cs-method"),
    "src": ("src", "ip", "client_ip", "remote_ip", "remote_addr", "x_forwarded_for"),
    "ua": ("ua", "user_agent", "http_user_agent", "cs-user-agent"),
}


def _parse_generic_json(line: str) -> Record | None:
    record = _load_json(line)
    if record is None:
        return None
    path = _first(record, _GENERIC_FIELDS["path"])
    timestamp = _to_epoch(_first(record, _GENERIC_FIELDS["ts"]))
    if not path or timestamp is None:
        return None
    return {
        "ts": timestamp,
        "src": _client_ip(_first(record, _GENERIC_FIELDS["src"]) or ""),
        "method": _first(record, _GENERIC_FIELDS["method"]) or "GET",
        "path": path,
        "status": _as_int(_first(record, _GENERIC_FIELDS["status"])),
        "ua": _first(record, _GENERIC_FIELDS["ua"]) or "",
    }


def _nginx_time(stamp: str) -> float | None:
    match = _NGINX_TIME.match(stamp)
    if match is None or match[2] not in _MONTHS:
        return None
    day, month, year, hour, minute, second, zone = match.groups()
    offset = (1 if zone[0] == "+" else -1) * (int(zone[1:3]) * 60 + int(zone[3:5]))
    moment = datetime(int(year), _MONTHS[month], int(day), int(hour), int(minute), int(second),
                      tzinfo=timezone(timedelta(minutes=offset)))
    return moment.timestamp()


def _to_epoch(value) -> float | None:
    """A timestamp as epoch seconds (number or numeric string) or an ISO-8601 string."""
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    try:
        return float(value)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _client_ip(value: str) -> str:
    """The real client is the first hop of an X-Forwarded-For chain."""
    return _strip_port(value.split(",", 1)[0].strip())


def _strip_port(address: str) -> str:
    address = address.strip()
    if address.startswith("["):                       # [IPv6]:port
        return address[1:].split("]", 1)[0]
    if address.count(":") == 1:                        # IPv4:port
        return address.split(":", 1)[0]
    return address                                     # bare IPv4 or IPv6


def _header(request: dict, name: str) -> str:
    value = request.get("headers", {}).get(name)
    if isinstance(value, list):
        return value[0] if value else ""
    return value or ""


def _first(record: dict, names: tuple[str, ...]):
    return next((record[name] for name in names if record.get(name) not in (None, "")), None)


def _as_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _load_json(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    return record if isinstance(record, dict) else None
