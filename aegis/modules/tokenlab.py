"""Deeper login-token tests (advanced profile), run on the address that tokens.forge_tests has already shown to need the token.
 A. forgeries that need no secret: small RSA keys, keys or certificates that the token itself brings along, loose signature reading, the JSON form of a token, encrypted tokens
 B. tests with a validly signed but changed token: only when the operator supplies the signing secret of the TEST system (AuthConfig.token_secret)
 C. a token made for another service: only when the operator supplies one (AuthConfig.foreign_tokens)
Changed tokens always stay those of the test account: AEGIS never writes another person's name into one."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import re
import secrets
import time
from urllib.parse import urlparse

from ..models import Finding
from ..models import Verification as V
from . import access
from .tokens import HM, _der, _ib, b64, enc, hs, jwk, rs256, rsa_key

LOCAL = {"127.0.0.1", "localhost", "::1"}
STACK = re.compile(r"(?i)(goroutine \d+|traceback \(most recent|panic:|\bat [\w.$]+\([\w.]+:\d+\)|stack ?trace|runtime error|unhandled exception|\.(py|go|js|rb|php|java)[\":]*:? ?(line )?\d+)")


def _tlv_name(cn: str) -> bytes:
    return _der(0x30, _der(0x31, _der(0x30, bytes.fromhex("0603550403") + _der(0x0C, cn.encode()))))


def certificate(n: int, d: int) -> bytes:
    """A self-signed certificate for AEGIS' throw-away key (DER)."""
    integer = lambda v: _der(2, (b"\x00" if _ib(v)[0] & 0x80 else b"") + _ib(v))      # noqa: E731
    alg = bytes.fromhex("300d06092a864886f70d01010b0500")
    now = dt.datetime.now(dt.timezone.utc)
    when = _der(0x30, b"".join(_der(0x17, (now + dt.timedelta(days=x)).strftime("%y%m%d%H%M%SZ").encode()) for x in (-1, 2)))
    spki = _der(0x30, bytes.fromhex("300d06092a864886f70d0101010500") + _der(3, b"\x00" + _der(0x30, integer(n) + integer(65537))))
    tbs = _der(0x30, _der(0xA0, integer(2)) + integer(secrets.randbits(62) | 1) + alg + _tlv_name("aegis test") + when + _tlv_name("aegis test") + spki)
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(tbs).digest()
    k = len(_ib(n))
    sig = pow(int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t, "big"), d, n).to_bytes(k, "big")
    return _der(0x30, tbs + alg + _der(3, b"\x00" + sig))


def cube_root(n: int) -> int:
    """Smallest whole number whose cube is not below n."""
    lo, hi = 0, 1 << (n.bit_length() // 3 + 2)
    while lo < hi:
        m = (lo + hi) // 2
        if m ** 3 < n:
            lo = m + 1
        else:
            hi = m
    return lo


def low_exponent(hdr: dict, payload: str, n: int) -> str:
    """Bleichenbacher's 2006 forgery: with public exponent 3, a verifier that ignores what stands after the digest accepts a cube root."""
    head = enc({**hdr, "alg": "RS256"}) + "." + payload
    k = len(_ib(n))
    block = b"\x00\x01" + b"\xff" * 8 + b"\x00" + bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(head.encode()).digest()
    s = cube_root(int.from_bytes(block + b"\x00" * (k - len(block)), "big"))
    return head + "." + b64(s.to_bytes(k, "big"))


def loose_signatures(token: str) -> list[tuple[str, str, str]]:
    """Other spellings of the SAME signature. A strict server refuses all of them."""
    head, payload, sig = token.split(".")
    raw, alg = access._b64(sig), str(access.decode_jwt(token)[0].get("alg", ""))
    out = [("malleable", "with a character inside the signature that does not belong there", f"{head}.{payload}.{sig[:10]}*{sig[10:]}")]
    if alg in HM:
        out.insert(0, ("short-signature", "with only the first byte of its signature", f"{head}.{payload}.{b64(raw[:1])}"))
        out.insert(1, ("short-signature", "with only the first half of its signature", f"{head}.{payload}.{b64(raw[:len(raw) // 2])}"))
    elif alg.startswith("ES") and len(raw) % 2 == 0:
        h = len(raw) // 2
        padded = b64(b"\x00" + raw[:h] + b"\x00" + raw[h:])
        out.append(("malleable", "with its two signature numbers padded to a wrong length", f"{head}.{payload}.{padded}"))
    return out


T = {  # rule: (title, severity, cwe, impact, repair)
    "weak-rsa-key": ("Login tokens are signed with an RSA key that is too small", "high", "CWE-326", "Somebody can work out the private key from the public one and then sign a token for any user.", "Create a new RSA key of at least 2048 bits (or use ES256/EdDSA), publish it, and stop accepting the old one."),
    "jku-injection": ("Server fetches the checking key from an address that the login token names", "critical", "CWE-347", "Anyone can sign a token with their own key and let the server fetch that key.", "Ignore the jku and x5u fields. Read keys only from one fixed address in the server's settings."),
    "x5u-injection": ("Server fetches the checking certificate from an address that the login token names", "critical", "CWE-347", "Anyone can sign a token with their own key and let the server fetch the certificate.", "Ignore the jku and x5u fields. Read keys only from one fixed address in the server's settings."),
    "x5c-injection": ("Server trusts any certificate that is enclosed in the login token", "critical", "CWE-295", "Anyone can make a certificate and sign tokens for any user with it.", "Ignore the x5c field, or accept only certificates that lead to your own certificate authority."),
    "issuer-injection": ("Server fetches keys from whatever issuer the login token names", "critical", "CWE-346", "Anyone can run a key server and sign tokens that this server accepts.", "Compare the issuer (iss) with a fixed list before any key is fetched."),
    "low-exponent": ("Token signatures can be forged because the padding is not checked (RSA exponent 3)", "critical", "CWE-347", "Anyone can compute a signature without the private key.", "Use the standard signature check of a maintained library and a key with exponent 65537."),
    "short-signature": ("Server accepts a shortened token signature", "critical", "CWE-347", "A one-byte signature can be guessed in at most 256 tries, so any token can be forged.", "Refuse a signature whose length is not exactly right, then compare all of it in constant time."),
    "malleable": ("Server accepts several spellings of one token signature", "low", "CWE-347", "The same token has many valid spellings, so a list of blocked or used tokens can be avoided.", "Decode the signature strictly: only base64url characters and exactly the right length."),
    "json-form": ("Server accepts an unsigned login token written in JSON form", "critical", "CWE-347", "Anyone can write a token for any user.", "Accept only the compact form (three parts with dots) and refuse a token without a signature."),
    "kid-ldap": ("The key name in a login token reaches a directory search (LDAP injection)", "critical", "CWE-90", "Anyone can point the server at an empty or known key and forge tokens.", "Escape the key name before it goes into the search, or look it up in a fixed table. Never accept an empty key."),
    "jwe-short-tag": ("Server accepts an encrypted token whose check value was shortened", "critical", "CWE-354", "Encrypted tokens can be changed without the server noticing.", "Refuse a check value that is not exactly 16 bytes; use the standard decryption of a maintained library."),
    "jwe-curve": ("Server does arithmetic with an invalid key inside an encrypted token (invalid curve)", "high", "CWE-325", "With many such requests an attacker can work out the server's private key.", "Check that the sender's key lies on the curve before using it (update the JOSE library), and give one general error for every failure."),
    "expired-accepted": ("Server accepts a login token that has expired", "high", "CWE-613", "A stolen token works for ever.", "Switch on the library's checks for exp, nbf and iat."),
    "claim-removal": ("Server accepts a login token without the fields that limit it", "medium", "CWE-287", "A token without an expiry date, or made for another service, keeps working.", "Require exp, iat, iss, aud and sub, and compare iss and aud with your own values."),
    "scope-ignored": ("A login token without the needed permission still works", "high", "CWE-862", "Permissions that were not granted can be used.", "Check the token's scope or role for every operation and answer 403 when it is missing."),
    "claim-crash": ("A strange value in a login token crashes the server and shows internal details", "medium", "CWE-248", "Internal details leak, and the part of the program that crashed may be open to more.", "Check the type, length and content of every field before using it, and return a general error page."),
    "foreign-accepted": ("Server accepts a login token that was made for another service", "critical", "CWE-346", "Whoever runs another service with the same login provider can enter this one as any of its users.", "Compare the token's audience (aud) and issuer (iss) with your own fixed values."),
}


def finding(aud, rule, label, url, ev, ver=V.CONFIRMED.value, sev=""):
    title, s, cwe, impact, fix = T[rule]
    return Finding(title=f"{title} ({urlparse(url).path or '/'})", category="session", severity=sev or s, asset=aud.host, source="aegis-access", url=url, rule_id=f"jwt:{rule}:{label}", confidence="high", verification=ver, cwe=[cwe],
                   evidence=ev + " No token is stored.", impact=impact, remediation=fix)


def small_key(aud, label, url, token):
    hdr, _, sig = access.decode_jwt(token)
    bits = len(access._b64(sig)) * 8
    if not re.match(r"(RS|PS)\d", str(hdr.get("alg", ""))) or not 256 <= bits < 2048:
        return []
    return [finding(aud, "weak-rsa-key", label, url, f"The signature of the test account's token is {bits} bits long, which is the size of the key. The recommended minimum is 2048.", sev="critical" if bits <= 768 else "high")]


async def outside_keys(aud, token, send) -> tuple[list[tuple[str, str]], str]:
    """Key server tests: AEGIS offers its own key on this machine. Possible only when the target runs here too."""
    if urlparse(aud.base).hostname not in LOCAL:
        return [], "tests with an outside key server not run (they need a target on the same machine)"
    from .deep import Ear
    hdr, claims, _ = access.decode_jwt(token)
    payload = token.split(".")[1]
    n, d = rsa_key()
    ear, hits = Ear(), []
    try:
        cert = certificate(n, d)
        pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(re.findall(".{1,64}", base64.b64encode(cert).decode())) + "\n-----END CERTIFICATE-----\n"
        keys = json.dumps({"keys": [jwk(n, "aegis")]})
        ear.docs.update({"k.json": ("application/json", keys), "c.pem": ("application/x-pem-file", pem), ".well-known/jwks.json": ("application/json", keys)})
        h = {**hdr, "kid": "aegis"}
        if await send(rs256({**h, "x5c": [base64.b64encode(cert).decode()]}, payload, n, d)):
            hits.append(("x5c-injection", "signed with AEGIS' own key, whose self-made certificate was enclosed"))
        for host in ear.addresses():
            root = f"http://{host}:{ear.port}"
            ear.docs[".well-known/openid-configuration"] = ("application/json", json.dumps({"issuer": root, "jwks_uri": root + "/.well-known/jwks.json"}))
            for rule, tok, how in (("jku-injection", rs256({**h, "jku": root + "/k.json"}, payload, n, d), "that named AEGIS' own key list (jku)"),
                                   ("x5u-injection", rs256({**h, "x5u": root + "/c.pem"}, payload, n, d), "that named AEGIS' own certificate (x5u)"),
                                   ("issuer-injection", rs256(h, enc({**claims, "iss": root}), n, d), "that named AEGIS' own server as its issuer")):
                if rule not in [x for x, _ in hits]:
                    ear.hits.clear()
                    if await send(tok) and ear.hits:
                        hits.append((rule, how + "; the server fetched the key from there"))
    finally:
        ear.close()
    return hits, ""


async def signed_changes(aud, label, url, token, call, ok, secret) -> tuple[list[Finding], str]:
    """The operator gave the signing secret of the test system: change one thing at a time and sign properly."""
    hdr, claims, _ = access.decode_jwt(token)
    alg = str(hdr.get("alg", ""))
    if alg not in HM:
        return [], "changed-token tests need an HS256/384/512 token"
    sign = lambda c: hs(hdr, enc(c), secret.encode(), alg)      # noqa: E731
    if not ok(await call(url, sign({**claims, "aeg": "1"}))):
        return [], "the supplied signing secret does not fit: changed-token tests not run"
    out, now = [], int(time.time())
    old = {**claims, "exp": now - 86400 * 30, "iat": now - 86400 * 31}
    old.pop("nbf", None)
    if ok(await call(url, sign(old))):
        out.append(finding(aud, "expired-accepted", label, url, "The test account's token, signed again with an expiry date 30 days in the past, was accepted."))
    gone = []
    for c in ("exp", "iat", "iss", "aud", "sub"):
        if c in claims and ok(await call(url, sign({k: v for k, v in claims.items() if k != c}))):
            gone.append(c)
    if gone:
        out.append(finding(aud, "claim-removal", label, url, f"The token was accepted without: {', '.join(gone)}.", sev="medium" if {"exp", "aud", "iss"} & set(gone) else "low"))
    crash = []
    for name, val in claims.items():
        if name in ("exp", "iat", "nbf", "iss", "aud", "jti"):
            continue
        for kind, bad in (("a number", 7), ("nothing (null)", None), ("an object", {"a": 1}), ("a very long text", "A" * 5000), ("special characters", "[({*+?\\'\"<")):
            r = await call(url, sign({**claims, name: bad}))
            if r is not None and r.status_code >= 500:
                crash.append((name, kind, bool(STACK.search(r.text[:50_000]))))
                break
    if crash:
        out.append(finding(aud, "claim-crash", label, url, "Server errors: " + "; ".join(f"field '{n}' holding {k}" + (" (the answer shows program internals)" if st else "") for n, k, st in crash) + ".", sev="medium" if any(c[2] for c in crash) else "low"))
    return out, f"changed-token tests with the supplied signing secret: {len(out)} problem(s)"


async def scope_test(aud, label, token, secret, post) -> list[Finding]:
    """Approved write tests only: an operation that a permission guards is repeated with a token that lacks it."""
    hdr, claims, _ = access.decode_jwt(token)
    drop = [k for k in ("scope", "scp", "scopes", "permissions", "roles", "role") if claims.get(k)]
    if not drop or str(hdr.get("alg")) not in HM:
        return []
    bare = hs(hdr, enc({k: v for k, v in claims.items() if k not in drop}), secret.encode(), hdr["alg"])
    for f in [x for x in (aud.crawl_res.forms if aud.crawl_res else []) if x["method"] == "post"][:6]:
        body = {x["name"]: x.get("value") or "aegis" for x in f["inputs"] if x["name"]}
        good, none, weak = await post(f["action_url"], token, body), await post(f["action_url"], "", body), await post(f["action_url"], bare, body)
        if good is not None and none is not None and weak is not None and good.status_code < 300 and none.status_code in (401, 403) and weak.status_code < 300:
            return [finding(aud, "scope-ignored", label, f["action_url"], f"POST worked with the normal token (HTTP {good.status_code}) and equally with a token from which {', '.join(drop)} had been removed (HTTP {weak.status_code}); without a token it is refused.")]
    return []


async def encrypted(aud, label, url, token, call, ok) -> tuple[list[Finding], str]:
    """A five-part (encrypted) token."""
    head, key, iv, ct, tag = token.split(".")
    out = []
    if ok(await call(url, ".".join((head, key, iv, ct, b64(access._b64(tag)[:1]))))):
        out.append(finding(aud, "jwe-short-tag", label, url, "The test account's encrypted token was accepted with only the first byte of its check value."))
    try:
        hdr = json.loads(access._b64(head))
    except ValueError:
        return out, "encrypted token: header not readable"
    if isinstance(hdr.get("epk"), dict) and hdr["epk"].get("x"):
        wrong = await call(url, ".".join((head, key, iv, ct, b64(b"\x01" * 16))))
        size = len(access._b64(hdr["epk"]["x"]))
        off = await call(url, ".".join((enc({**hdr, "epk": {**hdr["epk"], "x": b64((1).to_bytes(size, "big")), "y": b64((1).to_bytes(size, "big"))}}), key, iv, ct, tag)))
        if wrong is not None and off is not None and (off.status_code, off.text[:300]) != (wrong.status_code, wrong.text[:300]) and re.search(r"(?i)curve|not (a |on )?.{0,12}point|P-\d{3}", off.text[:2000]):
            out.append(finding(aud, "jwe-curve", label, url, "A token with an impossible sender's key gets its own error message, different from the one for a wrong check value.", V.LIKELY.value))
    return out, f"encrypted token: {len(out)} problem(s)"


async def run(aud, label, url, token, call, ok) -> tuple[list[Finding], str]:
    hdr, _, _ = access.decode_jwt(token)
    head, payload, _ = token.split(".")
    out, notes, hits = small_key(aud, label, url, token), [], {}

    async def send(t):
        return ok(await call(url, t))
    tests = loose_signatures(token)
    tests.append(("json-form", "written in JSON form without a signature", json.dumps({"payload": payload, "protected": head, "signature": ""}, separators=(",", ":"))))
    tests += [("kid-ldap", "whose key name (kid) contains a directory search that matches an entry without a key", hs({**hdr, "kid": k}, payload, b"", "HS256")) for k in ("*", "*)(objectClass=*")]
    tests += [("low-exponent", "with a computed cube root as signature", low_exponent(hdr, payload, n)) for n, e in getattr(aud, "_rsa_public", []) if e == 3 and n.bit_length() >= 1536]
    for rule, how, tok in tests:
        if rule not in hits and await send(tok):
            hits[rule] = how
    more, note = await outside_keys(aud, token, send)
    hits.update(more)
    notes += [note] if note else []
    out += [finding(aud, r, label, url, f"The address refuses a missing and a nonsense token, but answered normally to a copy of the test account's token {how}.") for r, how in hits.items()]
    return out, "; ".join([f"{len(tests) + 4} deeper forgeries: " + (", ".join(hits) if hits else "all refused (good)")] + notes)
