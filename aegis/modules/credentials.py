"""How a site deals with stolen passwords.

  * leaked lists on the site - pages or files that hold many `e-mail:password` lines
  * test accounts            - the passwords supplied for this test: among the most used ones?
  * sign-up policy           - does the site let a new user choose a password that is on every attacker's list?  (creates test accounts: disposable targets only)
  * second factor            - does the signed-in area mention two-step verification at all?  (a hint for a person, never a finding on its own)"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urljoin, urlparse

from .. import passwords as P
from ..models import Finding, Verification as V
from ..scope import ScopeError
from . import auth, crawler

CONF, LIKELY, MANUAL = V.CONFIRMED.value, V.LIKELY.value, V.NEEDS_MANUAL.value
TOP = ("password123", "12345678", "qwerty123")                     # long enough for the usual 8-character rule, and in every leak list
SIGNUP = re.compile(r"(?i)regist|sign-?up|join|create-?account|daftar")
TWO_STEP = re.compile(r"(?i)two[- ]?(factor|step)|2fa|\bmfa\b|authenticator app|one[- ]time (code|password)|passkey|webauthn|pengesahan dua")
REFUSE = re.compile(r"(?i)too (weak|common|short|simple)|weak password|common password|choose (a|another) (stronger|different)|must (contain|be|have|include)|not allowed|has (appeared|been found) in|breach|leaked|invalid password|terlalu (lemah|pendek|mudah)")


def _add(aud, **kw):
    return Finding(asset=aud.host, source="aegis-credentials", category="credentials", **kw)


def _signup_form(sources):
    for label, cl, res in sources:
        for f in res.forms:
            pw = [x for x in f["inputs"] if x["type"] == "password" and x["name"]]
            named = SIGNUP.search(f["action_url"] + " " + (f.get("page") or ""))
            if f["method"] == "post" and f.get("page") and (named and pw or len(pw) == 2 and len(f["inputs"]) >= 4 and not re.search(r"(?i)old|current", " ".join(x["name"] for x in f["inputs"]))):
                return label, f
    return None, None


async def _register(aud, f, user, pw):
    """One new account through the site's own form, with a fresh visitor session. Returns (client, response) or None."""
    from .flows import filler
    cl = auth._new_client(verify=not (aud.auth_cfg and aud.auth_cfg.allow_invalid_tls))
    pg = await aud.get(f["page"], client=cl)
    form = f
    if pg is not None:
        form = next((g for g in crawler.parse_html(pg.text[:600_000]).forms if {x["name"] for x in g["inputs"]} == {x["name"] for x in f["inputs"]}), f)
    data = {}
    for x in form["inputs"]:
        v = pw if x["type"] == "password" else filler(x, user, aud.base)
        if x["name"] and v is not None:
            data[x["name"]] = v
    r = await aud.get(urljoin(f["page"], form["action"] or f["page"]), method="POST", client=cl, data=data)
    return cl, r


def _accepted(r, page) -> bool:
    if r is None or r.status_code >= 400:
        return False
    if REFUSE.search(re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", r.text[:200_000])) and _has_new_password_box(r.text):
        return False
    return not _has_new_password_box(r.text)


def _has_new_password_box(text) -> bool:
    return any(sum(x["type"] == "password" for x in f["inputs"]) for f in crawler.parse_html(text[:300_000]).forms if SIGNUP.search(f["action"] + " " + " ".join(x["name"] for x in f["inputs"])) or sum(x["type"] == "password" for x in f["inputs"]) > 1)


async def signup_policy(aud, sources) -> tuple[list, str]:
    label, f = _signup_form(sources)
    if not f:
        return [], "no sign-up form found, so its password rule was not tested"
    path = urlparse(f["page"]).path
    strong = "Aeg-" + secrets.token_urlsafe(14) + "7!"
    cl, r = await _register(aud, f, "aegu" + secrets.token_hex(4), strong)
    await cl.aclose()
    if not _accepted(r, f["page"]):
        return [_add(aud, title="The sign-up form could not be used, so its password rule needs a manual look", severity="info", url=f["page"], rule_id=f"inconclusive:signup-policy:{path}", confidence="low",
                     verification=MANUAL, evidence="AEGIS sent the form with a long random password and did not get an account (extra fields, a code by e-mail or a captcha may be needed).",
                     remediation="Try to sign up with 'password123'. The site should refuse it.")], "sign-up form present but it did not accept AEGIS' own strong password: INCONCLUSIVE"
    taken = []
    for weak in TOP:
        cl, r = await _register(aud, f, "aegu" + secrets.token_hex(4), weak)
        await cl.aclose()
        if _accepted(r, f["page"]):
            taken.append(weak)
    if not taken:
        return [], f"sign-up at {path} refuses the {len(TOP)} commonly leaked passwords that were tried"
    return [_add(aud, title="New users may choose passwords that are on every attacker's list", severity="medium", url=f["page"], rule_id=f"auth:accepts-leaked-password:{path}", confidence="high",
                 verification=CONF, cwe=["CWE-521", "CWE-1391"],
                 evidence=f"The sign-up form created test accounts with {len(taken)} of {len(TOP)} passwords from the top of the public leak lists.",
                 impact="Attackers try leaked passwords first. Every account with such a password can be opened within a few attempts.",
                 remediation="Compare new passwords with a list of leaked ones (for example Pwned Passwords, by its first 5 fingerprint characters only) and refuse those. Ask for at least 8, better 12 characters, "
                             "allow long phrases, and add two-step verification.")], f"sign-up at {path} accepts {len(taken)} of {len(TOP)} commonly leaked passwords"


async def run(aud) -> tuple[list, str]:
    out, notes = [], []
    sources = [("anonymous", aud.client, aud.crawl_res)] if aud.crawl_res else []
    sources += [(f"logged in as {k}", s.client, r) for k, (s, r) in aud._auth.items()]
    seen = set()
    for label, _, res in sources:
        for u, t in res.texts.items():
            p = urlparse(u).path
            n, hashed = P.dump_lines(t)
            if n >= 5 and p not in seen:
                seen.add(p)
                out.append(_add(aud, title=f"{p} hands out a list of e-mail addresses with passwords", severity="critical", url=u, rule_id=f"credentials:dump:{p}", confidence="high", verification=LIKELY,
                                cwe=["CWE-200", "CWE-522"], evidence=f"{n} lines have the form e-mail:password ({hashed} of them hold a password hash), seen as {label}. The lines are not stored in this report.",
                                impact="Everyone on the list can be attacked here and on every other site where the same password is used.",
                                remediation="Remove the file, find out who fetched it (server log), make the people on the list change their passwords and tell them, and store only slow password hashes (Argon2id, bcrypt)."))
    cfg = aud.auth_cfg
    for a in (cfg.accounts if cfg else []):
        why = P.weak_reasons(a.password, (a.username,)) if a.password else []
        if why:
            out.append(_add(aud, title=f"Test account '{a.label}' has a guessable password", severity="info", url=aud.base + "/", rule_id=f"credentials:test-account:{a.label}", confidence="high", verification=V.INFORMATIONAL.value,
                            cwe=["CWE-521"], evidence="Reason: " + "; ".join(why) + ". The password is not stored.", remediation="Harmless on a test copy. If this account exists on the live site, change its password now."))
    if aud._auth:
        signed = " ".join(t for _, r in aud._auth.values() for t in list(r.texts.values())[:40])
        notes.append("two-step verification is mentioned in the signed-in area" if TWO_STEP.search(signed) else "no word about two-step verification was seen in the signed-in area (ask the owner)")
    if cfg and cfg.write_approved and (cfg.manifest or {}).get("disposable") is True and aud.profile == "advanced":
        try:
            fs, note = await signup_policy(aud, sources)
            out += fs
            notes.append(note)
        except ScopeError as e:
            notes.append(f"sign-up policy not tested ({e})")
    else:
        notes.append("sign-up password rule NOT tested (creates accounts: needs write approval and a disposable target)")
    return out, "; ".join(notes)
