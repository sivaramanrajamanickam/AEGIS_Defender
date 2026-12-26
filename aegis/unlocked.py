"""Unlocked addresses: which parts of a site's own program read or change data without asking who is calling?

The source code is read, never run, and nothing is sent. For every address AEGIS answers three questions:
  * does it read or change stored data?
  * does it refuse a caller who is not signed in?
  * does it refuse a signed-in caller who has the wrong role?
Helpers in the same project (withAuth, requireAdmin, middleware, decorators) are followed, comments are ignored.

Understands: Next.js (pages/api and app/route), Express, Flask, FastAPI, plain PHP files. This is reading, not proof: a check hidden in an outside package or in the web server is not seen.
Whatever stays unclear is marked needs_manual and never called safe."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, Verification as V
from .sourcemap import MAX_BYTES, MAX_FILES, SKIP_DIR

JS = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE")

# ---- what a check looks like
IDENT = re.compile(r"""(?ix) getServerSession | getSession | getToken\b | getIronSession | unstable_getServerSession | currentUser\b | current_user | jwtVerify | jwt\.(?:verify|decode) | jsonwebtoken
    | (?:verify|validate|check|require|ensure|decode|get|with|is)_?(?:auth|login|logged|session|jwt|token|user\b|admin|role|permission)\w* | \bauth\(\s*\) | isAuthenticated | login_required | jwt_required
    | (?:req|request|ctx)\.(?:session|user|auth)\b | \$_SESSION | \bsession(?:\.get\(|\[|\??\.) | cookies?(?:\(\))?\)?(?:\.get\(|\[|\.)\s*["'(]?\w*(?:session|token|auth|jwt|sid)\w* | headers?(?:\(\))?(?:\.get\(|\[|\.)\s*["']?authorization | passport\.authenticate
    | \bauthorization\b | compare_digest | \bapi_?key\b | Depends\(\s*\w*(?:auth|user|login|session|token|admin)\w*""")
REFUSE = re.compile(r"""(?ix) \b40[13]\b | unauthori[sz]ed | forbidden | redirect\w*\( | throw\b | raise\b | \babort\( | header\(\s*["']location | \bdie\b | \bexit\b | login_required | jwt_required | passport\.authenticate
    | access[ ]denied | not[ ]logged | must[ ]be[ ]logged | notFound\(\)""")
ROLE = re.compile(r"""(?ix) (?:session|user|decoded|payload|claims|token|\bme|account|admin|current\w*|auth\w*|caller|\$_SESSION)\w*(?:\??\.\w+|\[["']\w+["']\]){0,3}(?:\??\.|\[["'])(?:roles?|is_?admin|is_?staff|permissions?|is_?superuser|user_?role|user_?type|level)\b
    | (?:require|check|has|with|verify|ensure|allow|only)_?(?:role|admin|permission|perm|staff|owner)\w*\s*\(? | roles_required | role_required | admin_required | permission_required | adminOnly | isAdmin\s*\(""")

# ---- what touches stored data
CHANGE = re.compile(r"""(?ix) \.(?:create|createMany|insert|insertOne|insertMany|insert_one|update|updateOne|updateMany|update_one|upsert|delete|deleteOne|deleteMany|delete_one|destroy|save|bulkWrite|replaceOne
    |findOneAnd\w+|findBy\w+And\w+|set|remove|bulkCreate|truncate)\s*\( | \b(?:setDoc|updateDoc|addDoc|deleteDoc|writeFile\w*|unlink\w*|rmSync|move_uploaded_file|file_put_contents)\s*\(
    | insert\s+into\s | update\s+[`"\[\w.$\{\}]+\s+set\s | delete\s+from\s | replace\s+into\s | truncate\s+table | db\.session\.(?:add|delete)""")
HARMLESS = re.compile(r"""(?ix) (?:createHash|createHmac|hash|hmac|hasher|digest|md5|sha256)[^\n;]{0,60}\.update\( | (?:headers?|cookies?|cookieStore|params|searchParams|cache|map|seen|res|response|url|store)\w*(?:\(\))?\)?\.(?:set|delete|save|remove)\(
    | URLSearchParams[^\n;]{0,40}\.(?:set|delete)\( | session\.(?:save|destroy)\(""")
READ = re.compile(r"""(?ix) \.(?:find|findOne|findMany|findFirst|findUnique|findAll|find_one|aggregate|select|getDocs?|toArray|fetchall|fetchone|fetch_all|fetch_assoc|query|execute)\s*\( | \b(?:getDocs?|readFile\w*|mysqli_query|pg_query)\s*\(
    | select\s[\s\S]{1,300}?\sfrom\s""")
PERSONAL = re.compile(r"(?i)user|student|staff|teacher|member|customer|patient|employee|pupil|murid|pelajar|guru|account|profile|librarian|prefect|attendance|kehadiran|contact|order|invoice|payment")
POWER = re.compile(r"(?i)admin|user|role|password|permission|setting|config|staff|account|wipe|reset|remove|delete|backup")
ADMINISH = re.compile(r"(?i)/admin|/manage|editUser|removeUser|updateSettings|/roles?\b|/settings\b")
EVERYBODYS = re.compile(r"/(?:remove|reset|delete|manage|edit)[A-Z_-]\w*")
OPEN_BY_DESIGN = re.compile(r"(?i)(^|[/_-])(login|log-in|signin|sign-in|logout|signout|register|signup|sign-up|auth|validate|session|csrf|health|healthz|ping|status|version|webhooks?|callback|forgot\w*|reset-?password|verify-?email|captcha|robots|sitemap|manifest)(\.php)?(/|$)")
ROLE_SAVED = re.compile(r"""(?ix) (?:const|let|var)\s*\{[^}]*\brole\b[^}]*\}\s*=\s*(?:await\s+)?\w*(?:req|request|body) | (?:body|data|form|json|input|\$_POST)(?:\.|\[["']|\.get\(["'])(?:role|is_?admin)\b""")
SPREAD = re.compile(r"""(?ix) (?:data|set|\$set)\s*:\s*(?:req\.body|body|await\s+req(?:uest)?\.json\(\)) | \.\.\.\s*(?:req\.body|body)\b | \.(?:update|create|insertOne|insert)\(\s*(?:\{\s*\})?\s*(?:req\.body|request\.(?:json|form))\s*\) | \*\*\s*(?:request\.(?:json|form)|data)\b""")
WHO_FROM_BODY = re.compile(r"""(?ix) (?:const|let|var)\s*\{[^}]*\b(?:username|user_?id|identifier|email|account_?id)\b[^}]*\}\s*=\s*(?:await\s+)?\w*(?:req|request|body) | (?:body|data|\$_POST)(?:\.|\[["']|\.get\(["'])(?:username|user_?id|identifier)\b""")
NEWPASS = re.compile(r"(?i)new_?password|changePassword|change_password|resetPassword|set_password")
OLDPASS = re.compile(r"(?i)(?:current|old|existing)_?password")


CALLER_ID = re.compile(r"""(?ix) (?:const|let|var)\s*\{[^}]*\b\w*id\b[^}]*\}\s*=\s*(?:await\s+)?\w*(?:req|request|params|ctx)\w*\.?(?:params|body|query)? | (?:params|query|body|args|form|json|\$_(?:GET|POST|REQUEST))(?:\.|\[["']|\.get\(["'])\w*id\b""")
OWNER = re.compile(r"""(?ix) (?:\bsession|\bme|\buser|current_user|token|decoded|payload|claims|\$_SESSION)(?:\??\.\w+|\[["']\w+["']\])*(?:\??\.|\[["']|\.get\(["'])(?:\w*id|sub|user\w*|email|owner)\b | \bowner\w*\s*(?:===?|!==?|=)""")


@dataclass
class Route:
    method: str
    path: str
    source: str                       # file:line
    changes: bool = False
    reads: bool = False
    login: str = "no"                 # yes | no | unclear
    role: bool = False
    by_middleware: bool = False
    notes: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)      # guard-like helpers whose text could not be read

    @property
    def open_by_design(self) -> bool:
        return bool(OPEN_BY_DESIGN.search(self.path))

    @property
    def state(self) -> str:
        if self.login == "yes":
            return "login and role" if self.role else "login only"
        return "unclear" if self.login == "unclear" else "NO CHECK"


# ------------------------------------------------------------------ reading text
def strip_comments(t: str, py: bool = False) -> str:
    """Blank out comments (a check that is commented out checks nothing), keep strings and line numbers."""
    rx = r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(#[^\n]*)""" if py else r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|(/\*[\s\S]*?\*/|(?<!:)//[^\n]*)"""
    return re.sub(rx, lambda m: m.group(1) if m.group(1) is not None else re.sub(r"[^\n]", " ", m.group(2)), t)


def block(t: str, i: int, pair: str = "{}") -> int:
    """End of the bracket that opens at or after position i. Strings are skipped."""
    depth, n, q = 0, len(t), ""
    while i < n:
        c = t[i]
        if q:
            if c == "\\":
                i += 1
            elif c == q:
                q = ""
        elif c in "\"'`":
            q = c
        elif c == pair[0]:
            depth += 1
        elif c == pair[1]:
            depth -= 1
            if depth <= 0:
                return i + 1
        i += 1
    return n


class Project:
    def __init__(self, folder: str):
        self.root = Path(folder).resolve()
        if not self.root.is_dir():
            raise ValueError(f"source folder not found: {folder}")
        found = [f for f in self.root.rglob("*") if f.suffix in (*JS, ".py", ".php") and f.is_file() and not f.is_symlink() and not f.name.endswith(".d.ts")
                 and not SKIP_DIR.search(str(f.relative_to(self.root).parent).replace("\\", "/") + "/") and "/.next/" not in "/" + f.relative_to(self.root).as_posix()]
        self.cut = len(found) > MAX_FILES
        self.big = [f for f in found[:MAX_FILES] if f.stat().st_size > MAX_BYTES]
        self.text = {f: strip_comments(f.read_text("utf-8", "replace"), f.suffix == ".py") for f in found[:MAX_FILES] if f not in self.big}

        self._imports: dict = {}
        self._names: dict = {}

    def rel(self, f: Path) -> str:
        return f.relative_to(self.root).as_posix()

    # -------------------------------------------------- JavaScript imports and helpers
    def resolve(self, f: Path, spec: str) -> Path | None:
        bases = [f.parent / spec] if spec.startswith(".") else [r / spec[2:] for r in (self.root, self.root / "src", self.root / "app")] if spec.startswith(("@/", "~/")) else [self.root / spec, self.root / "src" / spec]
        for b in bases:
            b = Path(re.sub(r"\.(js|ts|mjs|jsx|tsx)$", "", str(b)))
            for c in [b.parent / (b.name + e) for e in JS] + [b / ("index" + e) for e in JS]:
                c = c.resolve()
                if c in self.text:
                    return c
        return None

    def imports(self, f: Path) -> dict[str, tuple[Path | None, str]]:
        """local name -> (file or None when it is an outside package, name in that file)"""
        if f in self._imports:
            return self._imports[f]
        out: dict = {}
        self._imports[f] = out
        for what, spec in re.findall(r"""import\s+([\w*\s{},$]+?)\s+from\s*["']([^"']+)["']""", self.text[f]) + re.findall(r"""(?:const|let|var)\s+([\w{}\s,:$]+?)\s*=\s*require\(\s*["']([^"']+)["']\s*\)""", self.text[f]):
            tgt = self.resolve(f, spec)
            inner = re.search(r"\{([^}]*)\}", what)
            for part in (inner.group(1).split(",") if inner else []):
                a = re.split(r"\s+as\s+|\s*:\s*", part.strip())
                if a[0]:
                    out[a[-1]] = (tgt, a[0])
            d = re.match(r"\s*(?:\*\s+as\s+)?(\w+)", what)
            if d and not what.strip().startswith("{"):
                out[d.group(1)] = (tgt, "default")
        return out

    def define(self, f: Path, name: str) -> str | None:
        """Text of function `name` in file f."""
        t = self.text[f]
        if f not in self._names:
            self._names[f] = {a or b for a, b in re.findall(r"\b(?:function|const|let|var)\s+(\w+)|\bexports\.(\w+)", t)}
        if name != "default" and name not in self._names[f]:
            return None
        if name == "default":
            m = re.search(r"export\s+default\s+(?:async\s+)?(?:function\b)?|module\.exports\s*=", t)
            if not m:
                return None
            ref = re.match(r"\s*(\w+)\s*;?\s*(?:\n|$)", t[m.end():])
            return (self.define(f, ref.group(1)) or t[m.start():]) if ref and ref.group(1) not in ("async", "function") else t[m.start():]
        m = re.search(rf"\bfunction\s+{re.escape(name)}\s*\(|\b(?:const|let|var)\s+{re.escape(name)}\s*(?::[^=\n]+)?=|\bexports\.{re.escape(name)}\s*=", t)
        if not m:
            return None
        start = m.end() - 1 if t[m.end() - 1] == "(" else m.end()
        i = t.find("(", start)
        if i < 0 or i - start > 200 or ";" in t[start:i] or re.search(r"[\w)]\s*\n", t[start:i]):
            return t[m.start():t.find("\n", m.end())]
        i = block(t, i, "()")
        j = t.find("{", i)
        if j < 0 or j - i > 200:
            return t[m.start():(t.find(";", i) + 1) or i]
        return t[m.start():block(t, j)]

    def method(self, f: Path, obj: str, meth: str, imp: dict) -> tuple[Path, str] | None:
        """File and text of obj.meth, where obj is an imported module or an instance made with new."""
        if obj not in imp:
            m = re.search(rf"\b(?:const|let|var)\s+{re.escape(obj)}\s*=\s*new\s+(\w+)", self.text[f])
            if not m:
                return None
            obj = m.group(1)
        g = imp.get(obj, (f, ""))[0]
        if g is None:
            return None
        t = self.text[g]
        m = re.search(rf"(?:\bthis\.{re.escape(meth)}\s*=|\bexports\.{re.escape(meth)}\s*=|\b{re.escape(meth)}\s*[:=]\s*(?:async\b|function\b|\()|\bfunction\s+{re.escape(meth)}\s*\(|^\s*(?:static\s+|async\s+|public\s+)*{re.escape(meth)}\s*\([^)\n]*\)[^{{;\n]*\{{)", t, re.M)
        if not m:
            return None
        i = t.find("(", m.start())
        i = block(t, i, "()") if i >= 0 else m.end()
        j = t.find("{", i)
        return g, t[m.start():block(t, j)] if 0 <= j - i <= 200 else t[m.start():i]

    def expand(self, f: Path, body: str, depth: int = 0, seen: set | None = None) -> tuple[str, list[str]]:
        """The body together with the text of every helper of this project that it uses, and the guard-like names that come from outside."""
        seen = set() if seen is None else seen
        out, unknown, imp = [body], [], self.imports(f)
        if depth >= 5:
            return body, unknown
        for obj, meth in dict.fromkeys(re.findall(r"\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\b", body)):      # users.addUser(...): only that method, not the whole class around it
            hit = self.method(f, obj, meth, imp)
            if hit and (*hit[:1], obj, meth) not in seen:
                seen |= {(hit[0], obj, meth), (f, obj)}
                x, u = self.expand(hit[0], hit[1], depth + 1, seen)
                out.append(x)
                unknown += u
        words = r"(?<![\w$.])([A-Za-z_$][\w$]*)\b(?!\s*:)" if depth == 0 else r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\("      # the address itself may hand a check over by name; further down only what is called counts
        for name in dict.fromkeys(re.findall(words, re.sub(r"\bnew\s+\w+", " ", body))):
            if (f, name) in seen or name in ("if", "for", "while", "switch", "return", "function", "req", "res"):
                continue
            if name in imp:
                g, orig = imp[name]
                if g is None:
                    if re.search(r"(?i)auth|session|guard|protect|admin|role|permission|login", name):
                        unknown.append(name)
                    continue
            else:
                g, orig = f, name
            seen.add((f, name))
            d = self.define(g, orig)
            if d and not re.search(r"=\s*new\s+\w+", d[:200]) and d.strip() != body.strip() and len(d) < 30_000 and d not in body:
                x, u = self.expand(g, d, depth + 1, seen)
                out.append(x)
                unknown += u
        return "\n".join(out), unknown


# ------------------------------------------------------------------ judging one address
def judge(r: Route, own: str, full: str, unknown: list[str]) -> Route:
    """own: the text of the address itself; full: together with its helpers."""
    clean = HARMLESS.sub(" ", full)
    r.changes, r.reads = bool(CHANGE.search(clean)), bool(READ.search(clean))
    if re.fullmatch(r"GET|HEAD", r.method) and not r.changes and not r.reads:
        r.reads = bool(re.search(r"(?i)\b(?:fetch|axios)\b", clean))
    if r.login != "yes":                                       # not already guarded by a middleware
        ident, refuse = IDENT.search(full), REFUSE.search(full)
        outside = [u for u in unknown if re.search(rf"\b{re.escape(u)}\b", own)]
        if ident and refuse:
            r.login = "yes"
        elif ident or outside:
            r.login = "unclear"
            r.notes.append("the caller is looked up, but no refusal (401, 403, redirect) was found" if ident and not outside else f"relies on {', '.join(sorted(set(outside)))[:80]}, which AEGIS cannot read")
            r.unknown = sorted(set(outside))
    r.role = r.role or any(REFUSE.search(full[max(0, m.start() - 150):m.end() + 250]) for m in ROLE.finditer(full))      # a role that is only shown on the page refuses nobody
    asked = "\n".join(ln for ln in full.splitlines() if not re.search(r"\bif\b.*(?:\bnot\b|!)", ln))       # "if there is no session" says nothing about whose record it is
    if (CALLER_ID.search(full) or re.search(r"\{\w*id\}", r.path, re.I)) and r.login == "yes" and not r.role and (r.changes or r.reads) and not OWNER.search(asked):
        r.notes.append("which record is opened is decided by a number the caller sends, and no comparison with the owner was found")
    if ROLE_SAVED.search(own) and r.changes:
        checked = re.search(r"(?i)(allowed|valid|permitted)_?roles?|roles?\s*\.\s*includes\(\s*role|\brole\s+(?:not\s+)?in\s+[\[({A-Z]|includes\(\s*role\s*\)|z\.enum|in_array\(\s*\$role", full)
        r.notes.append("a role sent by the caller is saved" + ("" if checked else " and not compared with a list of allowed roles"))
    if SPREAD.search(own) and r.changes:
        r.notes.append("everything the caller sends is saved, also fields the page never shows")
    if NEWPASS.search(own) and r.changes:
        if not OLDPASS.search(full):
            r.notes.append("sets a new password without asking for the current one")
        if WHO_FROM_BODY.search(own):
            r.notes.append("whose password changes is decided by a name the caller sends")
    return r


# ------------------------------------------------------------------ Next.js
def _next_path(rel: str) -> tuple[str, str] | None:
    m = re.match(r"(?:.*/)?pages/(api/.+)\.(?:js|ts|jsx|tsx|mjs)$", rel)
    if m:
        p, kind = m.group(1), "pages"
    else:
        m = re.match(r"(?:(?:.*/)?src/|(?:.*/)?)app/(.+)/route\.(?:js|ts|mjs)$", rel)
        if not m:
            return None
        p, kind = "/".join(x for x in m.group(1).split("/") if not re.match(r"[(@]", x)), "app"
    return "/" + re.sub(r"\[+(?:\.\.\.)?(\w+)\]+", r"{\1}", re.sub(r"/index$", "", p)), kind


def _matcher(rx: str) -> re.Pattern | None:
    out = re.sub(r"/:\w+\*", "(?:/.*)?", rx)
    out = re.sub(r":\w+\*", ".*", out)
    out = re.sub(r"/:\w+\+", "/.+", out)
    out = re.sub(r":\w+", "[^/]+", out)
    try:
        return re.compile(out + r"/?$")
    except re.error:
        return None


def next_middleware(p: Project) -> tuple[Path, str, list] | None:
    for f, t in p.text.items():
        if re.fullmatch(r"(?:src/)?(?:middleware|proxy)\.(?:js|ts|mjs)", p.rel(f)):
            m = re.search(r"matcher\s*:\s*(\[[\s\S]*?\]|[\"'][^\"']+[\"'])", t)
            return f, t, [x for s in re.findall(r"[\"']((?:\\.|[^\"'])+)[\"']", m.group(1)) if s.startswith("/") and (x := _matcher(s))] if m else []
    return None


def _under(mw, p: Project, path: str) -> tuple[bool, bool]:
    """Is this address refused by the middleware? (login, role)"""
    if not mw:
        return False, False
    f, t, rx = mw
    if rx and not any(x.match(path) for x in rx):
        return False, False
    full = p.expand(f, t)[0]
    if not (IDENT.search(full) and REFUSE.search(full)):
        return False, False
    names = re.findall(r"startsWith\(\s*[\"'](/[^\"']*)[\"']", t)
    skipped = re.findall(r"startsWith\(\s*[\"'](/[^\"']*)[\"']\s*\)[^{;\n]*\)?\s*(?:\{\s*)?return\s+(?:NextResponse\.next|;|undefined)", t)
    if any(path.startswith(s) for s in skipped):
        return False, False
    if names and not skipped and not any(path.startswith(n) for n in names):
        return False, False
    return True, bool(ROLE.search(full))


def nextjs(p: Project) -> list[Route]:
    out, mw = [], next_middleware(p)
    for f, t in p.text.items():
        if f.suffix not in JS or not (np := _next_path(p.rel(f))):
            continue
        path, kind = np
        todo = []
        if kind == "app":
            for m in re.finditer(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b", t):
                todo.append((m.group(1), p.define(f, m.group(1)) or t, m.start()))
            for m in re.finditer(r"export\s+(?:const\s+)?\{([^}]*)\}\s*(?:=\s*(\w+))?", t):        # export const { GET, POST } = handlers
                todo += [(v, t, m.start()) for v in re.findall(r"\b(GET|POST|PUT|PATCH|DELETE)\b", m.group(1))]
        else:
            verbs = [v for v in VERBS if re.search(rf"method\s*(?:===?|!==?)\s*[\"']{v}[\"']|case\s+[\"']{v}[\"']", t)]
            m = re.search(r"export\s+default|module\.exports", t)
            if not m:
                continue
            todo = [(" ".join(verbs) or "ANY", t, m.start())]
        for verb, body, pos in todo:
            r = Route(verb, path, f"{p.rel(f)}:{t.count(chr(10), 0, pos) + 1}")
            ok, role = _under(mw, p, path)
            if ok:
                r.login, r.role, r.by_middleware = "yes", role, True
            full, unknown = p.expand(f, body)
            alone = judge(Route(verb, path, ""), body, full, unknown)
            r.by_middleware = ok and alone.login != "yes"
            out.append(judge(r, body, full, unknown))
    return out


# ------------------------------------------------------------------ Express
def express(p: Project) -> list[Route]:
    call = re.compile(r"\b(\w+)\s*\.\s*(get|post|put|patch|delete|all)\(\s*[\"'`](/[^\"'`\n]*)[\"'`]\s*,")
    use = re.compile(r"\b(\w+)\s*\.\s*use\(")
    mount: dict[Path, list[tuple[str, str, Path]]] = {}
    files = {f: t for f, t in p.text.items() if f.suffix in JS and (re.search(r"express|Router\(|fastify|koa", t) or re.search(r"\b(?:app|\w*[rR]outer|server)\.(?:get|post|put|patch|delete)\(", t))}
    for f, t in files.items():
        imp = p.imports(f)
        for m in use.finditer(t):
            args = t[m.end():block(t, m.end() - 1, "()") - 1]
            pre = re.match(r"\s*[\"'`](/[^\"'`]*)[\"'`]\s*,", args)
            for name in re.findall(r"\b(\w+)\b", args):
                g = imp.get(name, (None, ""))[0]
                if g and g in files and g != f and call.search(files[g]):
                    before = " ".join(t[u.end():block(t, u.end() - 1, "()") - 1] for u in use.finditer(t[:m.start()]) if not re.match(r"\s*[\"'`]", t[u.end():]))
                    mount.setdefault(g, []).append((pre.group(1).rstrip("/") if pre else "", args.replace(name, " ") + "\n" + before, f))
    out = []
    for f, t in files.items():
        if _next_path(p.rel(f)):
            continue
        for m in call.finditer(t):
            if re.search(r"(?i)axios|http|fetch|client|request|cache|supertest|^cy$", m.group(1)) or "${" in m.group(3):
                continue
            end = block(t, t.find("(", m.start()), "()")
            args = t[m.end():end]
            earlier = []
            for u in use.finditer(t[:m.start()]):              # app.use(requireLogin) counts for everything after it, app.use("/admin", check) for that path
                a = t[u.end():block(t, u.end() - 1, "()") - 1]
                pre = re.match(r"\s*[\"'`](/[^\"'`]*)[\"'`]\s*,", a)
                if u.group(1) == m.group(1) and (not pre or m.group(3).startswith(pre.group(1))):
                    earlier.append(a)
            for prefix, guard, g in mount.get(f, [("", "", f)]):
                own = args + "\n" + "\n".join(earlier)
                full, unknown = p.expand(f, own)
                if guard:
                    more, u2 = p.expand(g, guard)
                    full, own, unknown = full + "\n" + more, own + "\n" + guard, unknown + u2
                verb = m.group(2).upper().replace("ALL", "ANY")
                out.append(judge(Route(verb, prefix + re.sub(r":(\w+)\??", r"{\1}", m.group(3)), f"{p.rel(f)}:{t.count(chr(10), 0, m.start()) + 1}"), own, full, unknown))
    return out


# ------------------------------------------------------------------ Flask and FastAPI
def python(p: Project) -> list[Route]:
    out = []
    for f, t in p.text.items():
        if f.suffix != ".py" or not re.search(r"flask|fastapi|quart|starlette", t):
            continue
        try:
            tree = ast.parse(t)
        except SyntaxError:
            continue
        funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        prefix, base = {}, {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.targets[0], ast.Name):
                for k in n.value.keywords:
                    if k.arg in ("url_prefix", "prefix") and isinstance(k.value, ast.Constant):
                        prefix[n.targets[0].id] = str(k.value.value).rstrip("/")
                    if k.arg == "dependencies":
                        base[n.targets[0].id] = ast.unparse(k.value)

        def text(node, depth=0, seen=None):
            seen = set() if seen is None else seen
            s = ast.unparse(node) if not isinstance(node, str) else node
            for name in dict.fromkeys(re.findall(r"\b([A-Za-z_]\w*)\b", s)):
                if depth < 3 and name in funcs and name not in seen and funcs[name] is not node:
                    seen.add(name)
                    s += "\n" + text(funcs[name], depth + 1, seen)
            return s
        before = "\n".join(text(n) for n in funcs.values() if any("before_request" in ast.unparse(d) or ".middleware" in ast.unparse(d) for d in n.decorator_list))
        for n in funcs.values():
            for d in n.decorator_list:
                if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in ("route", "get", "post", "put", "patch", "delete") and d.args and isinstance(d.args[0], ast.Constant)
                        and isinstance(d.args[0].value, str)):
                    continue
                obj = ast.unparse(d.func.value)
                verbs = [d.func.attr.upper()] if d.func.attr != "route" else next(([str(e.value) for e in k.value.elts if isinstance(e, ast.Constant)] for k in d.keywords if k.arg == "methods" and isinstance(k.value, (ast.List, ast.Tuple, ast.Set))), ["GET"])
                own = ast.unparse(n) + "\n" + base.get(obj, "")
                full = text(n) + "\n" + text(base.get(obj, "")) + "\n" + before
                guards = [x for x in re.findall(r"Depends\((\w+)", own) if x not in funcs] + [m for x in n.decorator_list if x is not d and (m := ast.unparse(x).split("(")[0].split(".")[-1]) not in funcs]
                known = [g for g in guards if re.search(r"(?i)login_required|jwt_required|admin_required|roles?_required|permission_required", g)]
                r = Route(" ".join(verbs), prefix.get(obj, "") + re.sub(r"<(?:\w+:)?(\w+)>", r"{\1}", d.args[0].value), f"{p.rel(f)}:{n.lineno}")
                if known:
                    r.login = "yes"
                out.append(judge(r, own, full, [g for g in guards if g not in known and re.search(r"(?i)auth|user|session|login|admin|role|permission|token", g)]))
    return out


# ------------------------------------------------------------------ PHP
def php(p: Project) -> list[Route]:
    out, files = [], {f: t for f, t in p.text.items() if f.suffix == ".php"}

    def full(f, seen):
        seen.add(f)
        t = files[f]
        for spec in re.findall(r"""(?:include|require)(?:_once)?\s*\(?\s*(?:__DIR__\s*\.\s*|dirname\(__FILE__\)\s*\.\s*)?["']([^"']+\.php)["']""", files[f]):
            for g in ((f.parent / spec.lstrip("/")).resolve(), (p.root / spec.lstrip("/")).resolve()):
                if g in files and g not in seen:
                    t += "\n" + full(g, seen)
                    break
        return t
    for f, t in files.items():
        if re.search(r"(^|/)(includes?|inc|lib|classes|config|templates?|views|partials)/", p.rel(f)) or not re.search(r"\$_(?:GET|POST|REQUEST|FILES|SESSION)|php://input", t):
            continue
        out.append(judge(Route("POST" if re.search(r"\$_(?:POST|FILES)|php://input", t) else "GET", "/" + p.rel(f), p.rel(f) + ":1"), t, full(f, set()), []))
    return out


NOT_READ = {"composer.json": ("laravel/framework", "Laravel"), "manage.py": ("django", "Django"), "Gemfile": ("rails", "Rails"), "pom.xml": ("spring", "Spring"), "build.gradle": ("spring", "Spring")}


def read(folder: str) -> tuple[list[Route], list[str]]:
    """(addresses, plain sentences on what was not read)"""
    p = Project(folder)
    rs = nextjs(p) + express(p) + python(p) + php(p)
    notes = []
    for name, (word, label) in NOT_READ.items():
        f = p.root / name
        if f.is_file() and word in f.read_text("utf-8", "replace").lower():
            notes.append(f"{label} was found and is NOT understood yet: its addresses were not checked")
    if p.big:
        notes.append(f"{len(p.big)} very large files were not read")
    if p.cut:
        notes.append(f"only the first {MAX_FILES} files were read")
    if any(re.search(r"[\"']use server[\"']", t) for f, t in p.text.items() if f.suffix in JS):
        notes.append("Next.js server actions ('use server') were found and are NOT checked: each one needs its own login check")
    if not rs:
        notes.append("no address was recognised: this is NOT a clean result")
    seen, uniq = set(), []
    for r in rs:
        if (r.method, r.path, r.source) not in seen:
            seen.add((r.method, r.path, r.source))
            uniq.append(r)
    return sorted(uniq, key=lambda r: r.path), notes


FIX = ("At the top of this address, before anything is read or saved: 1. read the session on the server, 2. answer 401 when there is none, 3. answer 403 when the role is not allowed. "
       "Hiding a button or a page does not protect the address behind it.")
CODE = ("Example (Next.js): const me = await getSession(req); if (!me) return res.status(401).json({message:'Sign in first'}); "
        "if (!['Owner','Admin'].includes(me.role)) return res.status(403).json({message:'Not allowed'});")


def findings(rs: list[Route], asset: str) -> list[Finding]:
    out = []

    def add(r, rule, title, sev, ev, impact, fix, cwe, ver=V.LIKELY.value):
        out.append(Finding(title=title, category="access-control", severity=sev, asset=asset, url=r.source, source="aegis-code", rule_id=f"code:{rule}:{r.path}", evidence=ev, confidence="medium" if ver == V.LIKELY.value else "low",
                           verification=ver, impact=impact, remediation=fix, cwe=[cwe]))
    for r in rs:
        does = "changes" if r.changes else "reads"
        what = f"{r.method} {r.path}"
        extra = ("; " + "; ".join(r.notes)) if r.notes else ""
        touches = r.changes or r.reads
        word = r.path + " " + r.source
        if touches and r.login == "no" and not r.open_by_design:
            sev = "critical" if r.changes and POWER.search(word) else "high" if r.changes or PERSONAL.search(word) else "medium"
            add(r, "no-login", f"{r.path} {does} data without asking who is calling", sev, f"{what} in {r.source}: no login check found in the code, its helpers or the middleware{extra}.",
                "Anyone on the internet who knows the address can " + ("change or delete this data." if r.changes else "read this data."), FIX + " " + CODE, "CWE-306")
        elif touches and r.login == "unclear" and not r.open_by_design:
            add(r, "login-unclear", f"{r.path} {does} data and its login check is unclear", "medium", f"{what} in {r.source}{extra}.", "If the check does not stop the request, anyone can call this address.", "Look at the code: a caller without a session must get 401 and nothing else. " + FIX, "CWE-306", V.NEEDS_MANUAL.value)
        elif r.changes and r.login == "yes" and not r.role and (ADMINISH.search(word) or EVERYBODYS.search(r.path)) and not r.open_by_design:
            sure = bool(ADMINISH.search(word))
            add(r, "no-role", f"{r.path} lets every signed-in person change data", "high" if sure else "medium", f"{what} in {r.source}: a login is asked for, but no check of the role was found{extra}.",
                "A student account could do what only an administrator should.", "After the login check, compare the role stored in the session with the roles that may use this address, and answer 403 otherwise. " + CODE, "CWE-862", V.LIKELY.value if sure else V.NEEDS_MANUAL.value)
        if r.login == "yes" and r.by_middleware and touches:
            add(r, "middleware-only", f"{r.path} is protected only by the middleware", "low", f"{what} in {r.source}: the address itself does not check the caller.", "One wrong line in the matcher, or a flaw in the framework (CVE-2025-29927 was one), opens the address.",
                "Keep the middleware and check the session again inside the address.", "CWE-306", V.NEEDS_MANUAL.value)
        for n in r.notes:
            if n.startswith("a role sent") and (r.open_by_design or "not compared" in n):
                add(r, "role-from-caller", f"{r.path} saves a role that the caller chose", "high" if r.login != "yes" or r.open_by_design else "medium", f"{what} in {r.source}: {n}.", "Somebody can give themselves more rights.",
                    "New accounts always get the lowest role, set by the server. When an administrator changes a role, accept only names from a fixed list.", "CWE-269")
            elif n.startswith("everything the caller"):
                add(r, "saves-everything", f"{r.path} saves every field the caller sends", "medium", f"{what} in {r.source}: {n}.", "Hidden fields such as role or password can be changed.", "Name the allowed fields one by one and ignore the rest.", "CWE-915")
            elif n.startswith("which record"):
                add(r, "owner-unchecked", f"{r.path} may open other people's records", "high" if r.changes or PERSONAL.search(word) else "medium", f"{what} in {r.source}: {n}.", "A signed-in person changes the number in the address and sees or changes somebody else's record.",
                    "Take the user from the session and ask the database for records of that user only (WHERE id = ? AND owner = ?).", "CWE-639", V.NEEDS_MANUAL.value)
            elif n.startswith("whose password") or (n.startswith("sets a new password") and r.login != "yes"):
                add(r, "password-change", f"{r.path} can change somebody else's password", "high", f"{what} in {r.source}: {n}.", "An account can be taken over.",
                    "People change only their own password: take the account from the session, ask for the current password, and slow down wrong tries. Only administrators may set the password of others.", "CWE-620", V.NEEDS_MANUAL.value)
    return out


def table(rs: list[Route]) -> list[str]:
    return [f"{r.state:15} {('changes' if r.changes else 'reads' if r.reads else '-'):8} {r.method:14} {r.path}" + ("  (public on purpose?)" if r.open_by_design and r.login != "yes" else "") for r in rs]


def summary(rs: list[Route], notes: list[str]) -> str:
    data = [r for r in rs if r.changes or r.reads]
    n = {s: sum(r.state == s for r in data) for s in ("NO CHECK", "unclear", "login only", "login and role")}
    return (f"{len(rs)} addresses read, {len(data)} of them use stored data: {n['login and role']} check login and role, {n['login only']} check only the login, {n['unclear']} unclear, {n['NO CHECK']} have no check"
            + "".join("; " + x for x in notes))
