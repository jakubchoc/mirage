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

from .ingest import Parser, Record, _parse as _parse_native

# Formats offered on the command line. auto sniffs the stream (the default);
# jsonl is MIRAGE's own native line; the rest translate a real access log.
FORMATS = ("auto", "jsonl", "nginx", "clf", "caddy", "traefik", "json")

# The record fields every parser fills, so a field map (--fields) and the preview
# can name them in one vocabulary regardless of the source format.
RECORD_FIELDS = ("ts", "src", "method", "path", "status", "ua")

# Which record field each grouping choice reads. ip groups by client address,
# cookie by a logged session id; none disables grouping (pure behavioral
# segmentation, right for non-concurrent/batch traffic).
GROUP_FIELDS = {"ip": "src", "cookie": "session", "none": None}

_NGINX_LINE = re.compile(
    r'(?P<src>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<uri>\S+)[^"]*" (?P<status>\d{3}) \S+ '
    r'"[^"]*" "(?P<ua>[^"]*)"'
)
# Common Log Format — nginx/Apache without the referer and user-agent fields.
_CLF_LINE = re.compile(
    r'(?P<src>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<uri>\S+)[^"]*" (?P<status>\d{3})'
)
_NGINX_TIME = re.compile(r"(\d+)/(\w+)/(\d+):(\d+):(\d+):(\d+) ([+-]\d{4})")
_MONTHS = {month: index for index, month in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}


def parser(fmt: str) -> Parser:
    """Return the line parser for a format name.

    None means MIRAGE's native JSONL (the ingest default). "auto" returns a fresh
    sniffing parser that locks onto the first format a line parses as — so stdin
    and files alike need no --format for the common cases.
    """
    if fmt in (None, "jsonl"):
        return None
    if fmt == "auto":
        return AutoParser()
    parsers = {"nginx": _parse_nginx, "clf": _parse_clf, "caddy": _parse_caddy,
               "traefik": _parse_traefik, "json": _parse_generic_json}
    return parsers.get(fmt)


class AutoParser:
    """Sniff the format from the stream itself and then stay on that choice.

    The first line that any candidate parses decides the format; every later line
    uses it. Locking (rather than re-sniffing per line) keeps one log read as one
    format and makes the choice inspectable (chosen) for the connect preview.
    """

    def __init__(self) -> None:
        self._parse: Parser = None
        self.chosen: str | None = None

    def __call__(self, line: str) -> Record | None:
        if self._parse is not None:
            return self._parse(line)
        for name, candidate in _AUTO_CANDIDATES:
            record = candidate(line)
            if record is not None:
                self._parse, self.chosen = candidate, name
                return record
        return None


def field_parser(mapping: dict[str, str]) -> Parser:
    """A JSON parser driven by an explicit field map — the escape hatch for a log
    whose field names nothing built in knows. Keys are record fields (path, status,
    ip, ts, ua, method); values are the log's own keys, dotted for nested ones
    (e.g. path=request.uri). ip/ts accept the same shapes as every other parser."""
    def parse(line: str) -> Record | None:
        record = _load_json(line)
        if record is None:
            return None
        path = _dig(record, mapping.get("path"))
        timestamp = _to_epoch(_dig(record, mapping.get("ts")))
        if not path or timestamp is None:
            return None
        return {
            "ts": timestamp,
            "src": _client_ip(str(_dig(record, mapping.get("ip")) or "")),
            "method": _dig(record, mapping.get("method")) or "GET",
            "path": path,
            "status": _as_int(_dig(record, mapping.get("status"))),
            "ua": _dig(record, mapping.get("ua")) or "",
        }
    return parse


def parse_fields_arg(spec: str) -> dict[str, str]:
    """Turn 'path=RequestPath,status=DownstreamStatus,ip=ClientHost' into a map."""
    mapping = {}
    for pair in spec.split(","):
        key, _, value = pair.partition("=")
        key, value = key.strip(), value.strip()
        if key and value:
            mapping[key] = value
    return mapping


def group_field(choice: str) -> str | None:
    """Map a --group-by choice to the record field it partitions on."""
    return GROUP_FIELDS.get(choice)


def _dig(record: dict, key: str | None):
    """Read a field, following a dotted path into nested objects."""
    if not key:
        return None
    value = record
    for part in key.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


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


def _parse_clf(line: str) -> Record | None:
    match = _CLF_LINE.match(line.strip())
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
        "ua": "",
    }


def _parse_traefik(line: str) -> Record | None:
    """Traefik's JSON access log — the default ingress of a k3s/Kubernetes cluster.

    Its field names differ from every other JSON log (RequestPath, DownstreamStatus,
    ClientHost, StartUTC, request_User-Agent), which is why it earns its own parser
    rather than riding the generic mapper."""
    record = _load_json(line)
    if record is None:
        return None
    path = record.get("RequestPath")
    timestamp = _to_epoch(record.get("StartUTC") or record.get("time"))
    if not path or timestamp is None:
        return None
    return {
        "ts": timestamp,
        "src": _client_ip(record.get("ClientHost") or record.get("ClientAddr", "")),
        "method": record.get("RequestMethod", "GET"),
        "path": path,
        "status": _as_int(record.get("DownstreamStatus")),
        "ua": record.get("request_User-Agent", ""),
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


# Tried in order by AutoParser: most specific first, so a native line is never
# mistaken for generic JSON and a nested Caddy line never slips to the flat
# matchers. A text line fails every JSON parser and falls through to nginx/CLF.
# Defined after the parsers it names, so the module-level references resolve.
_AUTO_CANDIDATES = (
    ("jsonl", _parse_native), ("caddy", _parse_caddy), ("traefik", _parse_traefik),
    ("json", _parse_generic_json), ("nginx", _parse_nginx), ("clf", _parse_clf),
)
