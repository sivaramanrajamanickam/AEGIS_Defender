"""Reads documents instead of servers: OpenAPI descriptions and proxy settings (nginx, Traefik, Envoy, Caddy). Nothing is sent anywhere.
`check(path)` returns (rule, plain sentence, where) for each weak point."""
from __future__ import annotations

import json
import re

import yaml

WRITE = ("post", "put", "patch", "delete")


# ------------------------------------------------------------------ OpenAPI
def deref(spec, s, depth=0):
    while isinstance(s, dict) and "$ref" in s and depth < 20:
        cur = spec
        for part in str(s["$ref"]).lstrip("#/").split("/"):
            cur = cur.get(part.replace("~1", "/").replace("~0", "~"), {}) if isinstance(cur, dict) else {}
        s, depth = cur, depth + 1
    return s if isinstance(s, dict) else {}


def _schemas(spec, s, path="", depth=0):
    s = deref(spec, s)
    if depth > 8 or not s:
        return
    yield path, s
    for k, v in (s.get("properties") or {}).items():
        yield from _schemas(spec, v, f"{path}.{k}".strip("."), depth + 1)
    if "items" in s:
        yield from _schemas(spec, s["items"], path + "[]", depth + 1)
    for part in (s.get("allOf") or []) + (s.get("oneOf") or []) + (s.get("anyOf") or []):
        yield from _schemas(spec, part, path, depth + 1)


def openapi(spec: dict) -> list[tuple[str, str, str]]:
    out: dict[tuple[str, str], str] = {}

    def add(rule, text, where):
        out.setdefault((rule, text), where)
    local = re.compile(r"^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)")
    for s in spec.get("servers") or []:
        u = str(s.get("url", "")) if isinstance(s, dict) else ""
        if u.startswith("http://") and not local.match(u):
            add("servers-http", "unencrypted server address", u)
    schemes = (spec.get("components") or {}).get("securitySchemes") or spec.get("securityDefinitions") or {}
    top = spec.get("security")
    if not schemes and not top:
        add("no-security", "no login method is described at all", "document")
    for n, s in schemes.items():
        s = deref(spec, s)
        if s.get("type") == "apiKey" and s.get("in") == "query":
            add("key-in-address", "the key is sent inside the address, where logs keep it", n)
        if s.get("type") == "basic" or str(s.get("scheme", "")).lower() == "basic":
            add("basic-login", "name and password are sent with every request (HTTP Basic)", n)
        flows = s.get("flows") or ({s["flow"]: s} if s.get("flow") else {})
        for f, d in flows.items():
            if f in ("implicit", "password"):
                add("old-login-flow", "outdated OAuth login flow", f"{n}: {f}")
            for k in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                if str((d or {}).get(k, "")).startswith("http://"):
                    add("login-http", "login over an unencrypted address", f"{n}: {k}")
    for path, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        for m, op in ops.items():
            if m not in WRITE + ("get", "head") or not isinstance(op, dict):
                continue
            where, sec = f"{m.upper()} {path}", op.get("security", top)
            needs = bool(sec) and any(sec)
            if m in WRITE and not needs:
                add("open-write", "a changing operation needs no login", where)
            if sec and {} in sec and any(sec):
                add("optional-login", "the login is optional", where)
            codes = {str(c) for c in op.get("responses") or {}}
            if needs and {} not in sec and not codes & {"default", "4XX"} and not {"401", "403"} & codes:
                add("no-refusal", "no answer for refused callers (401/403) is described", where)
            for p in [deref(spec, x) for x in (ops.get("parameters") or []) + (op.get("parameters") or [])]:
                sch = deref(spec, p.get("schema") or p)
                if needs and p.get("in") == "path" and re.search(r"(?i)id$", str(p.get("name", ""))) and sch.get("type") == "integer":
                    add("counting-number", "records are named by a counting number that can be guessed", where)
            for ct in ((deref(spec, op.get("requestBody") or {})).get("content") or {}).values():
                for at, s in _schemas(spec, (ct or {}).get("schema") or {}):
                    at = f"{where} {at}".strip()
                    if s.get("type") == "array" and "maxItems" not in s:
                        add("endless-list", "a list without a maximum length", at)
                    if s.get("type") == "string" and "maxLength" not in s and not s.get("enum") and s.get("format") not in ("date", "date-time", "uuid", "email", "binary"):
                        add("endless-text", "a text without a maximum length", at)
                    if s.get("type") == "object" and s.get("properties") and s.get("additionalProperties", True) is not False:
                        add("extra-fields", "unknown extra fields are not refused", at)
    return [(r, t, w) for (r, t), w in out.items()]


def example(spec, op):
    """A small valid body for a described operation."""
    def make(s, depth=0):
        s = deref(spec, s)
        if "example" in s or "default" in s:
            return s.get("example", s.get("default"))
        if s.get("enum"):
            return s["enum"][0]
        t = s.get("type") or ("object" if "properties" in s else "string")
        if t == "object":
            return {k: make(v, depth + 1) for k, v in (s.get("properties") or {}).items() if depth < 5 and not deref(spec, v).get("readOnly")}
        if t == "array":
            return [make(s.get("items") or {}, depth + 1)] if depth < 5 else []
        return {"integer": 1, "number": 1, "boolean": True}.get(t, "aegis@example.com" if s.get("format") == "email" else "aegis")
    ct = (deref(spec, op.get("requestBody") or {})).get("content") or {}
    j = next((v for k, v in ct.items() if "json" in k), None)
    return make(j.get("schema") or {}) if j else {}


def answer(spec, op, code: int, ctype: str, body: str) -> list[str]:
    """Where one answer leaves its description. Names only, never values."""
    rs = op.get("responses") or {}
    r = rs.get(str(code)) or rs.get(f"{code // 100}XX") or rs.get("default")
    if not rs:
        return []
    if r is None:
        return [] if code >= 500 or code in (400, 422) else [f"answers with code {code}, which is not described"]
    content = deref(spec, r).get("content") or {}
    if not content:
        return []
    kind = ctype.split(";")[0].strip().lower()
    d = content.get(kind) or content.get("*/*") or next((v for k, v in content.items() if "json" in k and "json" in kind), None)
    if d is None:
        return [f"answers as {kind or 'no type'} instead of {', '.join(content)}"]
    if "json" not in kind:
        return []
    try:
        data = json.loads(body)
    except ValueError:
        return ["the answer is not valid JSON"]
    out = []

    def walk(s, v, at, depth=0):
        s = deref(spec, s)
        if depth > 8 or any(k in s for k in ("allOf", "oneOf", "anyOf")):
            return
        if isinstance(v, list):
            for x in v[:5]:
                walk(s.get("items") or {}, x, at + "[]", depth + 1)
        elif isinstance(v, dict) and s.get("properties"):
            props = s["properties"]
            for k in v:
                if k not in props and s.get("additionalProperties") is False:
                    out.append(f"undescribed field '{at}{'.' if at else ''}{k}'")
                elif k in props:
                    if deref(spec, props[k]).get("writeOnly"):
                        out.append(f"returns the write-only field '{k}'")
                    walk(props[k], v[k], f"{at}{'.' if at else ''}{k}", depth + 1)
            out.extend(f"the promised field '{k}' is missing" for k in s.get("required") or [] if k not in v and not deref(spec, props.get(k, {})).get("writeOnly"))
    walk(d.get("schema") or {}, data, "")
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------ proxy settings
PUBLIC_DNS = re.compile(r"\b(8\.8\.[48]\.[48]|1\.[01]\.[01]\.1|9\.9\.9\.9|208\.67\.22[02]\.22[02])\b")


def _nginx(t: str) -> list[tuple[str, str, str]]:
    out = []
    for m in re.finditer(r"location\s+(?:\^~\s+|=\s+)?(/[^\s{]*[^\s{/])\s*\{([^{}]*)\}", t):
        a = re.search(r"\balias\s+(\S+/)\s*;", m.group(2))
        if a:
            out.append(("alias-slash", "a missing slash opens the folder above the public one", f"location {m.group(1)}"))
    for m in re.finditer(r"\broot\s+(/etc\S*|/|/root\S*|/var|/home|/usr)\s*;", t):
        out.append(("root-folder", "the public folder is a system folder", m.group(1)))
    for m in re.finditer(r"\bresolver\s+([^;]+);", t):
        if PUBLIC_DNS.search(m.group(1)):
            out.append(("public-dns", "server names are looked up at a public DNS service", m.group(1).strip()))
    if re.search(r"proxy_set_header\s+(X-Forwarded-)?Host\s+\$http_", t):
        out.append(("host-passed-on", "the visitor's Host header is passed on unchecked", "proxy_set_header Host $http_host"))
    if re.search(r"\bautoindex\s+on\b", t):
        out.append(("folder-list", "folder contents are listed", "autoindex on"))
    if re.search(r"\bssl_protocols\b[^;]*\b(SSLv[23]|TLSv1(\.1)?)\s*[;\s]", t) and re.search(r"SSLv|TLSv1[\s;]|TLSv1\.1", t):
        out.append(("old-tls", "outdated TLS versions are allowed", "ssl_protocols"))
    return out


def _caddy(t: str) -> list[tuple[str, str, str]]:
    out = []
    if re.search(r"(?m)^\s*templates\b", t):
        out.append(("templates", "texts sent by visitors can be carried out as templates", "templates"))
    if re.search(r"\{(http\.request\.header|header)\.(X-Forwarded-Host|Host)\}", t, re.I):
        out.append(("host-passed-on", "the visitor's X-Forwarded-Host is passed on unchecked", "header_up"))
    if re.search(r"(?m)^\s*file_server\b[^\n]*\bbrowse\b", t):
        out.append(("folder-list", "folder contents are listed", "file_server browse"))
    return out


def _walk(d, path=""):
    if isinstance(d, dict):
        yield path, d
        for k, v in d.items():
            yield from _walk(v, f"{path}.{k}".strip("."))
    elif isinstance(d, list):
        for x in d:
            yield from _walk(x, path)


def _yaml_proxy(d: dict) -> list[tuple[str, str, str]]:
    out = []
    api = d.get("api") if isinstance(d.get("api"), dict) else {}
    if api.get("insecure") is True:
        out.append(("open-dashboard", "the control page of the proxy is open to everybody", "api.insecure"))
    for path, x in _walk(d):
        if path.endswith("forwardedHeaders") and x.get("insecure") is True or "0.0.0.0/0" in (x.get("trustedIPs") or [] if isinstance(x.get("trustedIPs"), list) else []):
            out.append(("anyone-forwards", "forwarding headers of any visitor are believed", path))
        if "*" in (x.get("accessControlAllowOriginList") or []) and x.get("accessControlAllowCredentials") is True:
            out.append(("cors-any", "every website may read answers with the visitor's login", path))
        if x.get("use_remote_address") is False and "xff_num_trusted_hops" in x:
            out.append(("anyone-forwards", "the visitor's own X-Forwarded-For is believed", path))
    sock = ((d.get("admin") or {}).get("address") or {}).get("socket_address") or {} if isinstance(d.get("admin"), dict) else {}
    if sock.get("address") in ("0.0.0.0", "::"):  # nosec B104 - looked for, not used
        out.append(("open-dashboard", "the control page of the proxy listens on every network address", "admin.address"))
    return out


def text(t: str, name: str = "") -> tuple[str, list[tuple[str, str, str]]]:
    """(kind of document, weak points)"""
    d = None
    try:
        d = yaml.safe_load(t)
    except yaml.YAMLError:
        pass
    if isinstance(d, dict) and ("openapi" in d or "swagger" in d):
        return "OpenAPI description", openapi(d)
    if isinstance(d, dict) and ({"static_resources", "admin"} & set(d) or {"entryPoints", "api", "http", "providers"} & set(d)):
        return "Envoy settings" if "static_resources" in d else "Traefik settings", _yaml_proxy(d)
    bare = re.sub(r"(?m)#.*$", "", t)                       # advice inside comments is not a setting
    if re.search(r"\b(server|location|http)\b[^;{]*\{", bare) and ";" in bare:
        return "nginx settings", _nginx(bare)
    if "caddyfile" in name.lower() or re.search(r"\b(reverse_proxy|file_server)\b", bare):
        return "Caddy settings", _caddy(bare)
    return "", []


def check(path: str) -> tuple[str, list[tuple[str, str, str]]]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return text(fh.read(2_000_000), path)
