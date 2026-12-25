"""Read the addresses and input names of a web application from its own source code (nothing is executed, nothing is sent).

A scanner that only follows links never sees pages that nothing links to. When the owner hands over the source code (`aegis scan URL --repo FOLDER`), AEGIS lists every
route with the names it reads, and tests them like any other page. What it does NOT take from the code is an opinion about flaws: the tests stay the same.

Understands: Flask / FastAPI, plain PHP files, Express, Spring. Other frameworks: give an OpenAPI file instead."""
from __future__ import annotations

import re
from pathlib import Path

SKIP_DIR = re.compile(r"(^|/)(vendor|node_modules|\.git|venv|\.venv|dist|build|tests?|spec|migrations|__pycache__|target)(/|$)")
MAX_FILES, MAX_BYTES, MAX_ROUTES = 1500, 600_000, 400
Q = r"""["']([\w.\-\[\]]{1,60})["']"""

PY_GET = re.compile(r"request\.(?:args|values|GET|query_params)(?:\.get(?:list)?\(|\[)\s*" + Q + r"""(?:\s*,\s*["']([^"'\n]{0,80})["'])?""")
PY_POST = re.compile(r"request\.(?:form|POST)(?:\.get(?:list)?\(|\[)\s*" + Q + r"""(?:\s*,\s*["']([^"'\n]{0,80})["'])?""")
PY_FILE = re.compile(r"request\.(?:files|FILES)(?:\.get(?:list)?\(|\[)\s*" + Q)
PY_COOKIE = re.compile(r"request\.(?:cookies|COOKIES)(?:\.get\(|\[)\s*" + Q)
PY_HEADER = re.compile(r"request\.headers(?:\.get\(|\[)\s*[\"']((?:X-)[\w-]{1,40})[\"']")
PY_RAW = re.compile(r"request\.(?:data|get_data|stream|body)\b")
PY_JSON = re.compile(r"request\.(?:get_json\(|json\b)")
PY_JSON_NAME = re.compile(r"request\.json(?:\.get\(|\[)\s*" + Q)
DANGER = re.compile(r"(?i)reset_?(lab|db|database|all)|(lab|db|database)_?reset|drop_?(db|database|all)|wipe|purge|factory|uninstall|confirm_reset|shutdown")
PY_ROUTE = re.compile(r"""^[ \t]*@\w+\.(route|get|post|put|patch|delete)\(\s*[rf]?["']([^"'\n]+)["']([^\n]*)""", re.M)
PHP_GET = re.compile(r"\$_(?:GET|REQUEST)\[\s*" + Q)
PHP_POST = re.compile(r"\$_POST\[\s*" + Q)
PHP_FILE = re.compile(r"\$_FILES\[\s*" + Q)
PHP_COOKIE = re.compile(r"\$_COOKIE\[\s*" + Q)
PHP_RAW = re.compile(r"php://input")
JS_ROUTE = re.compile(r"""\b(\w+)\.(get|post|put|patch|delete)\(\s*["'`](/[^"'`\n]*)["'`]""")
JS_MOUNT = re.compile(r"""\.use\(\s*["'`](/[^"'`\n]+)["'`]\s*,[^;\n]*?(\w+)\s*\)""")
JS_Q = re.compile(r"req\.query\.(\w+)|req\.query\[" + Q)
JS_B = re.compile(r"req\.body\.(\w+)|req\.body\[" + Q)
JS_DESTRUCT = re.compile(r"\{\s*([\w\s,:]{1,200})\}\s*=\s*req\.(query|body)")
SPRING = re.compile(r"""@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*["']([^"']*)["']""")
SPRING_PARAM = re.compile(r"""@RequestParam(?:\([^)]*?["'](\w+)["'][^)]*\))?\s*(?:final\s+)?[\w<>\[\]]+\s+(\w+)""")


XML_NAME = re.compile(r"""\.(?:find|findall|findtext|iterfind|iter|xpath|getElementsByTagName|SelectNodes|SelectSingleNode)\(\s*["'](?:\.?/{0,2})([A-Za-z_][\w.\-]{0,30})["']""")
LEFT = re.compile(r"(?i)\.(bak|backup|old|orig|save|swp|sql|sqlite3?|db|log|env|ini|ya?ml|json|zip|tar|t?gz|7z|csv|pem|key)$|~$|^\.env|^\.htpasswd$")
PHP_XML = re.compile(r"\$(\w+)((?:->[A-Za-z_]\w{0,30})+)(?!\w*\()")


def _xml_tags(body: str) -> list[str]:
    """Element names the code looks for in an XML document, so that a test document has the shape the program reads."""
    if not re.search(r"(?i)xml|etree", body):
        return []
    out = XML_NAME.findall(body)
    for fn, arg in re.findall(r"def (\w+)\(\s*(\w+)[^)]*\):", body):          # a small helper: txt('title') calls m.find(name)
        if re.search(rf"\.(?:find|findtext|findall)\(\s*{arg}\b", body):
            out += re.findall(rf"\b{fn}\(\s*[\"']([A-Za-z_][\w.\-]{{0,30}})[\"']", body)
    roots = set(re.findall(r"\$(\w+)\s*=\s*(?:@?simplexml_\w+|new SimpleXMLElement)", body))
    walked = set(re.findall(r"foreach\s*\([^)]*?\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)", body))
    for var, chain in PHP_XML.findall(body):
        if var in roots | walked:
            out += [t for t in chain.split("->") if t]
    return list(dict.fromkeys(out))[:20]


def _values(body: str, name: str) -> list[str]:
    """Fixed words the code compares this input with (mode == "template", case 'delete':). One test per word reaches code that a random word never does."""
    n = re.escape(name)
    out = re.findall(rf"""(?:\[\s*["']{n}["']\s*\][^=\n]{{0,20}}|\b{n}\b\s*|\${n}\s*)={{2,3}}\s*["']([\w.\-]{{1,40}})["']""", body)
    var = re.search(rf"""(\$?\w+)\s*=\s*[^;\n]*["']{n}["']""", body)
    if var:
        v = re.escape(var.group(1))
        out += re.findall(rf"""(?<!\w){v}\s*={{2,3}}\s*["']([\w.\-]{{1,40}})["']""", body)
        sw = re.search(rf"""switch\s*\(\s*{v}\s*\)""", body)
        if sw:
            out += re.findall(r"""case\s+["']([\w.\-]{1,40})["']\s*:""", body[sw.end():sw.end() + 40_000])
    return list(dict.fromkeys(out))[:12]


def _route(method, path, params=(), body="", defaults=None, files=(), cookies=(), headers=(), src="", raw=False, js=False, name="") -> dict:
    names = list(dict.fromkeys(params))
    return {"method": method, "path": path, "params": names + list(dict.fromkeys(headers)), "defaults": {k: v for k, v in (defaults or {}).items() if v},
            "choices": {n: c for n in names if (c := _values(body, n))}, "files": list(dict.fromkeys(files)), "cookies": list(dict.fromkeys(cookies)), "raw": raw, "json": js, "source": src, "tags": _xml_tags(body),
            "danger": bool(DANGER.search(" ".join([path, name, *names])))}


def _python(text: str, src: str) -> list[dict]:
    out, marks = [], list(PY_ROUTE.finditer(text))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        k = i + 1
        while k < len(marks) and not re.search(r"^[ \t]*(async )?def ", text[m.end():marks[k].start()], re.M):      # several decorators on one function
            k += 1
        end = marks[k].start() if k < len(marks) else len(text)
        body = text[m.end():end]
        verbs = re.findall(r"[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", m.group(3)) or [m.group(1).upper() if m.group(1) != "route" else "GET"]
        dq, dp = dict(PY_GET.findall(body)), dict(PY_POST.findall(body))
        helpers = set(re.findall(r"\b(_?[a-z]\w{3,})\(", body))                      # inputs are often read in a helper of the same file
        for h in list(helpers)[:40]:
            d = re.search(rf"^def {re.escape(h)}\(.*?(?=^(?:def |@|class )|\Z)", text, re.M | re.S)
            if d and "request." in d.group(0):
                dq.update({a: b for a, b in PY_GET.findall(d.group(0))})
                dp.update({a: b for a, b in PY_POST.findall(d.group(0))})
        files, cookies, heads = PY_FILE.findall(body), PY_COOKIE.findall(body), PY_HEADER.findall(body)
        js = bool(PY_JSON.search(body))
        fn = (re.search(r"def (\w+)", body) or ["", ""])[1]
        jn = PY_JSON_NAME.findall(body) + re.findall(r"""\b(?:data|body|payload|j|json_data|req)(?:\.get\(|\[)\s*""" + Q, body) if js else []
        for v in dict.fromkeys(verbs):
            if v == "GET":
                out.append(_route("GET", m.group(2), dq, body, dq, cookies=cookies, headers=heads, src=src, name=fn))
            elif v == "POST":
                raw = bool(PY_RAW.search(body))
                out.append(_route("POST", m.group(2), list(dp) + jn, body, dp, files, cookies, heads, src, raw, js, fn))
                if dq and "GET" not in verbs:
                    out[-1]["params"] = list(dict.fromkeys(out[-1]["params"] + list(dq)))
            else:
                out.append(_route(v, m.group(2), list(dp) + jn, body, {}, src=src, js=js, name=fn))
    return out


def _php(text: str, url: str, src: str) -> list[dict]:
    g, p = list(dict.fromkeys(PHP_GET.findall(text))), list(dict.fromkeys(PHP_POST.findall(text)))
    raw = bool(PHP_RAW.search(text))
    jn = re.findall(r"""\$(?:data|input|json|body|payload|request)\[\s*""" + Q, text) if raw and "json_decode" in text else []
    out = [_route("GET", url, g, text, cookies=PHP_COOKIE.findall(text), src=src)]
    if p or raw or PHP_FILE.search(text) or "'POST'" in text:
        out.append(_route("POST", url, p + jn, text, files=PHP_FILE.findall(text), src=src, raw=raw and not jn, js=bool(jn) and not p))
    return out


def _express(text: str, src: str, mounts: dict) -> list[dict]:
    out, marks = [], list(JS_ROUTE.finditer(text))
    pre = mounts.get(Path(src).stem, "")
    for i, m in enumerate(marks):
        body = text[m.end():marks[i + 1].start() if i + 1 < len(marks) else m.end() + 6000]
        q, b = [a or c for a, c in JS_Q.findall(body)], [a or c for a, c in JS_B.findall(body)]
        for names, kind in JS_DESTRUCT.findall(body):
            (q if kind == "query" else b).extend(n.split(":")[0].strip() for n in names.split(",") if n.strip())
        path = (pre if m.group(1) not in ("app", "server") else "") + re.sub(r":(\w+)\??", r"{\1}", m.group(3))
        verb = m.group(2).upper()
        out.append(_route(verb, path, q if verb == "GET" else b, body, src=src, js=verb != "GET"))
    return out


def _spring(text: str, src: str) -> list[dict]:
    if "@Controller" not in text and "@RestController" not in text:
        return []
    out, marks, pre = [], list(SPRING.finditer(text)), ""
    cls = re.search(r"\bclass\s+\w+", text)
    for i, m in enumerate(marks):
        if cls and m.start() < cls.start():
            pre = m.group(2).rstrip("/")
            continue
        body = text[m.end():marks[i + 1].start() if i + 1 < len(marks) else m.end() + 4000]
        verb = {"Request": "GET"}.get(m.group(1), m.group(1).upper())
        out.append(_route(verb, pre + "/" + m.group(2).lstrip("/"), [a or b for a, b in SPRING_PARAM.findall(body)], body, src=src))
    return out


def proxied(root: Path) -> list[str]:
    """Folders that the web server passes on to another program (ProxyPass, proxy_pass), from its settings, the Dockerfile and start scripts."""
    out: list[str] = []
    for f in root.rglob("*"):
        if (f.suffix in (".conf", ".sh", ".htaccess") or f.name.startswith(("Dockerfile", ".htaccess", "nginx"))) and f.is_file() and not f.is_symlink() and f.stat().st_size < 200_000 \
                and not SKIP_DIR.search(str(f.relative_to(root).parent).replace("\\", "/") + "/"):
            t = f.read_text("utf-8", "replace")
            out += re.findall(r"""ProxyPass\s+["']?(/[\w./-]+)""", t) + re.findall(r"""location\s+(?:\^~\s+|=\s+)?(/[\w./-]+)\s*\{[^}]*proxy_pass""", t)
    return [p for p in dict.fromkeys(out) if len(p) > 1][:20]


def docroot(root: Path, files: list[Path]) -> Path:
    """Folder that the web server publishes, for file-based PHP sites."""
    for n in ("public", "web", "htdocs", "public_html", "www", "html"):
        if any(root / n in f.parents for f in files):
            return root / n
    idx = sorted((f.parent for f in files if f.name == "index.php"), key=lambda x: len(x.parts))
    return idx[0] if idx else root


def routes(folder: str) -> list[dict]:
    """Every route found, most useful first. Raises ValueError when the folder does not exist."""
    root = Path(folder).resolve()
    if not root.is_dir():
        raise ValueError(f"source folder not found: {folder}")
    files = [f for f in root.rglob("*") if f.suffix in (".py", ".php", ".js", ".ts", ".java", ".kt") and f.is_file() and not f.is_symlink()
             and not SKIP_DIR.search(str(f.relative_to(root).parent).replace("\\", "/") + "/")][:MAX_FILES]
    text = {f: f.read_text("utf-8", "replace") for f in files if f.stat().st_size <= MAX_BYTES}
    php = [f for f in text if f.suffix == ".php"]
    dr = docroot(root, php) if php else root
    mounts: dict = {}
    for f, t in text.items():
        if f.suffix in (".js", ".ts"):
            names = dict(re.findall(r"""(?:const|let|var|import)\s+(\w+)\s*(?:=\s*require\(|from)\s*["'][^"']*?([\w\-]+)(?:\.\w+)?["']""", t))
            mounts.update({names.get(v, v): p for p, v in JS_MOUNT.findall(t)})
    out: list[dict] = []
    for f, t in text.items():
        rel = str(f.relative_to(root))
        if f.suffix == ".py":
            out += _python(t, rel)
        elif f.suffix == ".php":
            if dr not in f.parents and dr != f.parent or re.search(r"(^|/)(includes?|inc|lib|src|classes|config|templates?|views)/", str(f.relative_to(dr)) if dr in f.parents else rel):
                continue
            out += _php(t, "/" + str(f.relative_to(dr)).replace("\\", "/"), rel)
        elif f.suffix in (".js", ".ts"):
            out += _express(t, rel, mounts)
        else:
            out += _spring(t, rel)
    if php:                                                       # everything in the published folder of a PHP site can be downloaded, also what was left there by accident
        for f in sorted(dr.rglob("*")):
            rel = "/" + str(f.relative_to(dr)).replace("\\", "/")
            if LEFT.search(f.name) and f.is_file() and not f.is_symlink() and not SKIP_DIR.search(str(f.relative_to(dr).parent).replace("\\", "/") + "/") and len(out) < MAX_ROUTES:
                out.append(_route("GET", rel, src="file in the published folder"))
    for path in proxied(root):
        out.append(_route("GET", path, src="web server settings"))
    seen, uniq = set(), []
    for r in out:
        k = (r["method"], r["path"])
        if k not in seen and not re.search(r"\*|\(\?", r["path"]):
            seen.add(k)
            uniq.append(r)
    uniq.sort(key=lambda r: (not (r["params"] or r["raw"] or r["files"]), r["path"].count("/")))
    return uniq[:MAX_ROUTES]


def describe(rs: list[dict]) -> str:
    n = sum(len(r["params"]) + len(r["files"]) + len(r["cookies"]) for r in rs)
    return f"{len(rs)} addresses with {n} input names read from the source code"
