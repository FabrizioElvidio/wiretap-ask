"""Bounded local policy and decision journal. Caller holds the Ask lock."""
import ipaddress
import json
import os
import re
import secrets
import tempfile
import time
import unicodedata
from collections import deque
from pathlib import Path

def reusable(app):
    """Shared brokers and common interpreters cannot identify their callers."""
    name = os.path.basename(app).lower()
    return bool(app) and not re.fullmatch(
        r"(?:pasta|passt)(?:[.\-].*)?|(?:python|pypy|ruby|perl|php|lua|node|java)"
        r"[0-9.]*|nodejs|bash|dash|sh|zsh|wine(?:64)?|flatpak|bwrap|xdg-dbus-proxy",
        name)



class Archive:
    days=lost=0
    error=""
    def __init__(self,path):
        pass
    def append(self,row):
        pass


FIELDS = set("name description enabled priority action process uid source destination sport dport protocol log".split())


def ports(value):
    if value == "*":
        return 0, 65535
    if not re.fullmatch(r"[0-9]{1,5}(-[0-9]{1,5})?", value):
        raise ValueError("Expected port or range")
    parts = value.split("-")
    low, high = int(parts[0]), int(parts[-1])
    if not 1 <= low <= high <= 65535:
        raise ValueError("Invalid port range")
    return low, high


def networks(value):
    if value == "*":
        return ()
    values = value.split(",")
    if len(values) > 16 or "%" in value:
        raise ValueError("Use up to 16 IP addresses or CIDRs")
    return tuple(ipaddress.ip_network(v.strip()) for v in values)


EXTRA = {"host": "*", "interface": "*", "pid": "*", "parent": "*", "ancestor": "*", "path_regex": "", "host_regex": ""}


def pattern(value):
    if not value:
        return None
    if len(value) > 160 or "{" in value or "}" in value:
        raise ValueError("Use simple regular expressions up to 160 characters")
    try:
        from pydantic_core import SchemaValidator, SchemaError
    except ImportError as exc:
        raise ValueError("Regex engine unavailable") from exc
    try:
        return SchemaValidator({"type":"str", "pattern":value, "regex_engine":"rust-regex"}).isinstance_python
    except (SchemaError, ValueError) as exc:
        raise ValueError("Regex engine unavailable or invalid pattern") from exc


def compile_rule(row):
    if not isinstance(row, dict) or not FIELDS <= set(row) <= FIELDS | EXTRA.keys():
        raise ValueError("Invalid rule fields")
    for k, v in row.items():
        if k in ("enabled", "log"):
            if type(v) is not bool:
                raise ValueError("Expected boolean")
        elif k == "priority":
            if type(v) is not int or not 0 <= v <= 999:
                raise ValueError("Priority must be 0–999")
        elif (not isinstance(v, str) or len(v) > (80 if k == "name" else 1024)
              or v.strip() != v or any(unicodedata.category(c).startswith("C") for c in v)):
            raise ValueError("Invalid text field")
    if not row["name"] or row["action"] not in ("allow", "deny", "ask") or row["protocol"] not in ("TCP", "UDP", "*"):
        raise ValueError("Invalid rule")
    if row["uid"] != "*" and not re.fullmatch("[0-9]{1,10}", row["uid"]):
        raise ValueError("Invalid UID")
    app = row["process"]
    pinned = re.fullmatch(r"[0-9]+@[a-f0-9]+[.][a-f0-9]+[.][a-f0-9]+:/.+", app)
    if row["action"] == "allow" and (not pinned or not reusable(app)):
        raise ValueError("Allow requires a reusable full application identity from an event")
    if not pinned and app != "*" and not app.startswith("/"):
        raise ValueError("Expected full application identity or absolute path")
    opts = {**EXTRA, **row}
    if opts["pid"] != "*" and not re.fullmatch(r"[1-9][0-9]{0,8}", opts["pid"]):
        raise ValueError("Invalid process ID")
    if opts["interface"] != "*" and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}",opts["interface"]):
        raise ValueError("Invalid interface")
    if opts["ancestor"] != "*" and not opts["ancestor"].startswith("/"):
        raise ValueError("Ancestor requires an absolute path")
    if opts["parent"] != "*" and not opts["parent"].startswith("/"):
        raise ValueError("Parent requires an absolute path")
    host = opts["host"].lower()
    hosts = tuple(part.strip() for part in host.split(","))
    if host not in ("*", "?") and (len(hosts) > 32 or any(
            len(h) > 253 or not re.fullmatch(r"(?:[*][.])?[a-z0-9-]+(?:[.][a-z0-9-]+)*", h)
            for h in hosts)):
        raise ValueError("Use up to 32 hostnames or *.example.org, or ? alone for missing names")
    if host == "?" and opts["host_regex"]:
        raise ValueError("Missing names cannot match a pattern")
    if row["action"] == "allow" and any(opts[k] != EXTRA[k] for k in ("host","host_regex","pid","parent","ancestor")):
        raise ValueError("Observed names and transient identifiers cannot authorize traffic")
    return (row, networks(row["source"]), networks(row["destination"]), ports(row["sport"]),
            ports(row["dport"]), opts, pattern(opts["path_regex"]), pattern(opts["host_regex"]), hosts)


class Desk:
    def __init__(self, path=None):
        self.path = path.with_suffix(".advanced.json") if path else None
        self.events = deque(maxlen=512)
        self.archive = Archive(path)
        self.has_names = False
        self.revision = secrets.token_hex(16)
        self.rules = []
        if self.path and self.path.exists():
            if self.path.stat().st_size > 5_000_000:
                raise ValueError("Policy too large")
            self.rules = self.prepare(json.loads(self.path.read_text()))
        self.needs_parent = any(x[0]["enabled"] and (x[5]["parent"] != "*" or x[5]["ancestor"] != "*") for x in self.rules)

    @staticmethod
    def prepare(rows):
        if not isinstance(rows, list) or len(rows) > 256:
            raise ValueError("Maximum 256 advanced rules")
        compiled = [compile_rule(row) for row in rows]
        if len({r[0]["name"].casefold() for r in compiled}) != len(rows):
            raise ValueError("Duplicate rule name")
        return sorted(compiled, key=lambda rule: rule[0]["priority"])

    def update(self, body):
        if not isinstance(body, dict) or body.get("revision") != self.revision:
            raise ValueError("Refresh before editing")
        rows = [r[0] for r in self.rules]
        if set(body) == {"revision", "days"}:
            self.archive.configure(body["days"])
            self.revision = secrets.token_hex(16)
            return
        if set(body) == {"revision", "batch"}:
            batch = body["batch"]
            if not isinstance(batch, list) or not 1 <= len(batch) <= 64:
                raise ValueError("Invalid batch")
            seen = set()
            for item in batch:
                if not isinstance(item,dict) or set(item) != {"index","enabled"}:
                    raise ValueError("Invalid item")
                i, enabled = item["index"], item["enabled"]
                if (type(i) is not int or not 0 <= i < len(rows) or i in seen
                        or (enabled is not None and type(enabled) is not bool)):
                    raise ValueError("Invalid toggle")
                seen.add(i)
                rows[i] = None if enabled is None else dict(rows[i], enabled=enabled)
            self.replace([r for r in rows if r is not None])
            return
        if set(body) == {"revision", "clear_history"} and body["clear_history"] is True:
            if self.archive.days:
                self.archive.configure(self.archive.days, clear=True)
            self.events.clear()
            return
        if set(body) != {"revision", "index", "rule"}:
            raise ValueError("Invalid change")
        i, row = body["index"], body["rule"]
        if type(i) is not int or not -1 <= i < len(rows):
            raise ValueError("Unknown index")
        if i == -1:
            rows.append(row)
        elif row is None:
            rows.pop(i)
        else:
            rows[i] = row
        self.replace(rows)

    def replace(self, rows):
        compiled = self.prepare(rows)
        if not self.has_names and any(r[0]["enabled"] and (r[5]["host"] != "*" or r[7]) for r in compiled):
            raise ValueError("Domain rules need Wiretap capture")
        if self.path:
            with tempfile.NamedTemporaryFile(dir=self.path.parent, mode="w", delete=False) as f:
                tmp = Path(f.name)
                try:
                    json.dump(rows, f, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                    f.close()
                    tmp.replace(self.path)
                finally:
                    tmp.unlink(missing_ok=True)
        self.rules = compiled
        self.needs_parent = any(x[0]["enabled"] and (x[5]["parent"] != "*" or x[5]["ancestor"] != "*") for x in compiled)
        self.revision = secrets.token_hex(16)

    def snapshot(self):
        return dict(days=self.archive.days, history_error=self.archive.error,
                    history_lost=self.archive.lost, observed_names=self.has_names,
                    revision=self.revision, rules=[r[0].copy() for r in self.rules],
                    events=list(reversed(self.events)))

    def match(self, key, source, context=None):
        if not self.rules:
            return None
        app, dst, port, proto = key
        src, sport = source
        uid, _, path = app.partition(":")
        src, dst = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        ctx = context or {}
        name = ctx.get("host","")
        for row, sources, targets, sp, dp, opts, path_re, host_re, hosts in self.rules:
            if (row["enabled"] and row["process"] in ("*", app, path)
                    and row["uid"] in ("*", uid.partition("@")[0])
                    and row["protocol"] in ("*", proto)
                    and sp[0] <= sport <= sp[1] and dp[0] <= port <= dp[1]
                    and (not sources or any(src in n for n in sources))
                    and (not targets or any(dst in n for n in targets))
                    and opts["pid"] in ("*",str(ctx.get("pid")))
                    and opts["parent"] in ("*",ctx.get("parent"))
                    and (opts["ancestor"] == "*" or opts["ancestor"] in ctx.get("ancestors", ()))
                    and opts["interface"] in ("*",ctx.get("interface"))
                    and (hosts == ("*",) or (not name and hosts == ("?",)) or
                         any(h == name or (h.startswith("*.") and name.endswith(h[1:])) for h in hosts))
                    and (not host_re or (name and host_re(name)))
                    and (not path_re or (path and path_re(path)))):

                return row
        return None

    def record(self, key, source, instance, count, allow, reason, failed=False, context=None):
        app, dst, port, proto = key
        ctx = context or {}
        self.events.append(dict(host=ctx.get("host",""),interface=ctx.get("interface",""),
                                parent=ctx.get("parent",""),time=int(time.time()), process=app if len(app) <= 1024 else "",
                                pid=instance[0] if instance else None, source=source[0], sport=source[1],
                                destination=dst, dport=port, protocol=proto, packets=count,
                                action="send error" if failed else "allow" if allow else "deny", reason=reason))
        self.archive.append(self.events[-1])


def preview_rule(raw, *, users=None, binaries=None):
    """Translate a single local JSON rule into a disabled draft, never install it."""
    def unique(items):
        if len(dict(items)) != len(items):
            raise ValueError("Duplicate JSON fields")
        return dict(items)

    if not isinstance(raw, str) or not 1 <= len(raw) <= 8192:
        raise ValueError("Expected one rule up to 8192 characters")
    try:
        row = json.loads(raw, object_pairs_hook=unique)
        if isinstance(row, list) and len(row) == 1:
            row = row[0]
        if not isinstance(row, dict):
            raise ValueError("Expected one rule")
        if FIELDS <= set(row) <= FIELDS | EXTRA.keys():
            row["enabled"] = False
            compile_rule(row)
            return row
        valid = {"name","description","created","updated","enabled","precedence","nolog",
                 "action","duration","operator"}
        if set(row) - valid or row["duration"] != "always" or row["action"] not in ("deny","allow"):
            raise ValueError("Only persistent deny and allow templates are supported")
        out = dict(**EXTRA, name=row["name"], description=row.get("description",""), enabled=False,
                   priority=10 if row.get("precedence") else 100, log=not row.get("nolog"),
                   action="deny" if row["action"] == "deny" else "ask",
                   process="*", uid="*", protocol="*", source="*", sport="*", destination="*", dport="*")
        mapping = {"process.id":"pid","iface.out":"interface","process.parent.path":"ancestor",
                   "dest.host":"host","process.path":"process", "user.id":"uid", "protocol":"protocol",
                   "dest.ip":"destination", "dest.network":"destination", "dest.port":"dport",
                   "source.ip":"source", "source.network":"source", "source.port":"sport"}
        op = row["operator"]
        if op["type"] == "list" and op["operand"] == "list":
            if set(op) - {"type","operand","sensitive","data","list"}:
                raise ValueError("Unsupported list modifier")
            items = op.get("list") or json.loads(op["data"], object_pairs_hook=unique)
            if op.get("data") and op.get("list"):
                other = json.loads(op["data"], object_pairs_hook=unique)
                if [dict(item, list=item.get("list") or []) for item in other] != [
                        dict(item, list=item.get("list") or []) for item in items]:
                    raise ValueError("Conflicting operator lists")
        else:
            items = [op]
        if not isinstance(items,list) or not 1 <= len(items) <= 7:
            raise ValueError("Unsupported operator list")
        for item in items:
            operand = item["operand"]
            value = item["data"]
            kind = item["type"]
            if operand == "user.name" and kind == "simple":
                if not users or value not in users:
                    raise ValueError("Offline conversion requires an explicit --user NAME=UID")
                key, value = "uid", users[value]
            elif operand in ("process.hash.md5", "process.hash.sha1") and kind == "simple":
                if not binaries or (operand, value) not in binaries:
                    raise ValueError("Offline conversion requires a matching --binary UID=/absolute/path")
                key, value = "process", binaries[operand, value]
            else:
                key = mapping[operand]
            missing = key == "host" and ((kind == "simple" and value == "") or
                                         (kind == "regexp" and value == "^$"))
            if missing:
                kind, value = "simple", "?"
            if kind == "regexp" and key in ("host","process"):
                key = "host_regex" if key=="host" else "path_regex"
                if not item.get("sensitive"):
                    value = "(?i)" + value
                expected = "regexp"
            elif kind == "range" and key in ("sport","dport"):
                expected = "range"
            else:
                expected = "network" if item["operand"].endswith(".network") else "simple"
            if (kind != expected
                    or item.get("list") or set(item) - {"type","operand","sensitive","data","list"}
                    or not isinstance(value, str) or not value or value == "*" or out[key] not in ("*","")):
                raise ValueError("Unsupported rule operand")
            if key in ("process","ancestor") and not operand.startswith("process.hash.") and not value.startswith("/"):
                raise ValueError("Expected absolute path")
            if key == "host" and not missing and ("," in value or value == "?" or "*" in value):
                raise ValueError("Expected one literal hostname")
            if key in ("source","destination") and "," in value:
                raise ValueError("Expected single address")
            out[key] = value.upper() if key == "protocol" else value
        compile_rule(out)
        return out
    except (TypeError, KeyError, AttributeError, RecursionError) as exc:
        raise ValueError("Unsupported policy") from exc


