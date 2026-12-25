"""All 119 challenges of cerberauth/api-vulns-challenges, one line each, so the score is always 'x of 119' and never 'x of the ones we picked'.
  wired        AEGIS scans the vulnerable and the fixed copy; `expect` is the family of finding that counts. AEGIS never sees `expect`.
  control      a secure API with nothing to find: AEGIS must stay quiet (no medium-or-higher finding about login or tokens)
  unsupported  AEGIS has no test for this yet. Counted as NOT TESTED, never as a pass.
  manual       cannot be judged by this kind of scan (no running server, needs an outside account or a person)
`seeds` is the endpoint list of the README; `bearer` are the example tokens the README hands out ("jwt" = ask the challenge itself for its sample token)."""
from __future__ import annotations

G = lambda p, *a: {"method": "GET", "path": p, "params": list(a)}      # noqa: E731
P = lambda p, *a: {"method": "POST", "path": p, "params": list(a)}     # noqa: E731


def wired(expect, *seeds, **k):
    return {"status": "wired", "expect": expect, "seeds": list(seeds), **k}


def jwt(expect, *seeds, **k):
    return wired(expect, *(seeds or [G("/")]), bearer=["jwt"], **k)


def no(reason):
    return {"status": "unsupported", "reason": reason}


def manual(reason):
    return {"status": "manual", "reason": reason}


VICTIM = {"bearer": ["victim-secret-token"]}
CACHE = "the cache tricks AEGIS knows are: private page kept for strangers, and an unkeyed host header; this variant needs another test"
RELAY = "needs real tokens from another service of the same login provider"
FIRE = "AEGIS has no Firebase tests yet"
CLAIM = "needs a validly signed token with changed claims, so the signing key or a second token from the server"

MANIFEST = {
    # access control and authentication
    "api-zombie-version": wired(r"api:undeclared", G("/openapi.json"), G("/v2/users")),
    "auth-not-verified": wired(r"access:token-ignored", G("/"), bearer=["aegis-test-token"]),
    "auth-unauthenticated-endpoint": wired(r"access:api-anon", G("/account")),
    "bola-bfla-two-identities": wired(r"access:(bola|bfla|api-cross|write-bola)", G("/openapi.json"), G("/orders/{id}"), G("/admin/users"), bearer=["token-user-a", "token-user-b", "token-admin"]),
    "mass-assignment-readonly": wired(r"access:mass-assignment", G("/openapi.json"), P("/users", "name", "email"), G("/users/{id}")),
    "discoverable": wired(r"api:openapi-public"),
    "exposed-files-base-path": wired(r"exposed:.*(\.env|\.bak|actuator|heapdump)|dirlist", G("/api/v1/items")),
    "rate-limit-missing": wired(r"ratelimit:login", P("/login", "username", "password"), P("/reset-password", "email"), P("/verify-otp", "code")),
    "response-sensitive-data-exposure": wired(r"api:sensitive|sensitive", G("/users/1"), G("/config")),
    "openapi-response-conformance": no("AEGIS does not compare answers with the API description field by field"),
    "openapi-insecure-spec": manual("a set of documents, not a running server"),
    "strong-api-key": {"status": "control", "seeds": [G("/")]},
    "strong-http-basic": {"status": "control", "seeds": [G("/")]},
    "jwt-strong-eddsa-key": {"status": "control", "seeds": [G("/")], "bearer": ["jwt"]},
    # injection
    "injection-sql-error-based": wired(r"probe:sqli", G("/users", "name"), P("/search", "name")),
    "injection-command-reflected": wired(r"probe:cmdi", G("/ping", "host")),
    "injection-xxe": wired(r"probe:xxe", P("/contact")),
    "injection-crlf-response-splitting": wired(r"probe:crlf", G("/locale", "lang")),
    "injection-ldap-xpath-header": wired(r"probe:(ldap|xpath|crlf)", G("/ldap/users", "uid"), G("/xpath/users", "name"), G("/track", "X-Request-Id")),
    "open-redirect": wired(r"probe:redirect", G("/login", "redirect_uri"), G("/logout", "next")),
    "ssrf-oast": wired(r"ssrf:probe", G("/import", "url"), P("/import", "url")),
    # HTTP configuration
    "cors-weak-origin-validation": wired(r"cors:(reflect|null|suffix|prefix|wildcard)", *[G(f"/cors/{x}") for x in ("wildcard", "reflection", "null-origin", "suffix-match", "prefix-match", "wildcard-credentials")]),
    "http-misconfigurations": wired(r"cors:|^cookie:|hdr:clickjacking|csp", *[G(x) for x in ("/cookies/no-expiration", "/cookies/not-httponly", "/cookies/samesite-none", "/cookies/unsecure", "/headers/cors-wildcard", "/headers/csp-frame-ancestors", "/http-method-override")]),
    "http-trace-track-enabled": wired(r"methods:trace"),
    "http-weak-security-headers": wired(r"hdr:(csp-unsafe-inline|referrer-policy-unsafe|hsts-short|permissions-policy-missing):/(csp-unsafe-inline|hsts-short-max-age|permissions-policy-missing|referrer-policy-unsafe-url)",
                                        *[G(f"/{x}") for x in ("csp-unsafe-inline", "hsts-short-max-age", "permissions-policy-missing", "referrer-policy-unsafe-url")]),
    "verbose-errors-version-disclosure": wired(r"generator|stack|verbose|version|trace", G("/users"), G("/users/abc")),
    "graphql-misconfigurations": wired(r"graphql:"),
    "apollo": wired(r"graphql:"),
    # proxies
    "nginx-alias-traversal": wired(r"alias|probe:traversal", G("/files/index.html"), env=True),
    "proxy-path-bypass": wired(r"access:path-bypass", G("/admin")),
    "proxy-client-ip-spoofing": wired(r"access:ip-spoof", G("/internal/admin")),
    "proxy-host-header-injection": wired(r"host:reflected", P("/password-reset", "email")),
    "proxy-cors-misconfiguration": wired(r"cors:(reflect|null)", G("/api/account")),
    "proxy-info-disclosure": wired(r"verbose|stack|exposed:|dirlist", G("/error"), G("/actuator/health"), G("/static/")),
    "proxy-open-ssrf": wired(r"ssrf:probe", G("/fetch", "url")),
    "proxy-security-headers": wired(r"hdr:(clickjacking|x-content-type-options|referrer-policy)|disc:", G("/")),
    "proxy-cache-deception": wired(r"cache:deception", G("/account"), **VICTIM),
    "proxy-template-injection": no("the template language of this proxy cannot do sums, so AEGIS' harmless 'does 3 x 13 become 39' question has no effect"),
    "proxy-rate-limit-bypass": no("AEGIS tests for a missing limit, not for one that a header can reset"),
    "proxy-http2-authority-spoofing": no("AEGIS speaks HTTP/1.1 only"),
    "proxy-request-smuggling": no("needs malformed raw requests that can disturb other visitors; not built, on purpose, until there is a safe way"),
    "proxy-waf-bypass": no("compares filter behaviour, which AEGIS does not do"),
    "proxy-config-static-analysis": manual("sample configuration files, not a running server"),
    "proxy-tls-misconfiguration": wired(r"tls:(accepts|legacy|weak)", scheme="https"),
    "tls-certificate-misconfiguration": wired(r"tls:expired", scheme="https"),
    "tls-http-accepted": wired(r"tls:(no-redirect|no-https)"),
    "tls-known-cves": no("AEGIS checks protocol versions and certificates, not Heartbleed-style handshake flaws (the optional testssl adapter does)"),
    "tls-weak-dh": no("AEGIS does not measure Diffie-Hellman group sizes (the optional testssl adapter does)"),
    # caches
    "cache-deception-static-extension": wired(r"cache:deception", G("/profile"), **VICTIM),
    "cache-deception-static-directory": wired(r"cache:deception", G("/account"), **VICTIM),
    "cache-deception-delimiter": wired(r"cache:deception", G("/account"), **VICTIM),
    "cache-deception-normalization": wired(r"cache:deception", G("/account"), **VICTIM),
    "cache-poisoning-unkeyed-header": wired(r"cache:poisoning", G("/")),
    "cache-poisoning-unkeyed-input-impact": wired(r"cache:poisoning", G("/page"), G("/go"), G("/api/context")),
    "cache-sensitive-data-exposure": wired(r"auth:cache-control|cache:", G("/dashboard")),
    **{f"cache-{x}": no(CACHE) for x in ("conditional-validators", "control-directive-validation", "cpdos-header-oversize", "cpdos-meta-character", "cpdos-method-override", "freshness-heuristic", "key-explosion-dos", "poisoning-fat-get",
                                         "poisoning-key-collision", "poisoning-parameter-cloaking", "poisoning-request-smuggling", "poisoning-url-parser-discrepancy", "stale-directive-bypass", "vary-misconfiguration")},
    # login tokens
    "jwt-alg-none-bypass": jwt(r"jwt:none-accepted"),
    "jwt-null-signature": jwt(r"jwt:null-signature"),
    "jwt-not-verified": jwt(r"jwt:not-verified"),
    "jwt-blank-secret": jwt(r"jwt:blank-secret"),
    "jwt-weak-hmac-secret": jwt(r"jwt:weak-secret"),
    "jwt-psychic-signature": jwt(r"jwt:psychic"),
    "jwt-jwk-header-injection": jwt(r"jwt:jwk-injection"),
    "jwt-kid-path-traversal": jwt(r"jwt:kid-traversal"),
    "jwt-kid-sql-injection": jwt(r"jwt:kid-sqli"),
    "jwt-kid-command-injection": jwt(r"jwt:kid-command"),
    "jwt-hmac-confusion": jwt(r"jwt:key-confusion"),
    "jwt-hmac-confusion-key-formats": jwt(r"jwt:key-confusion"),
    "jwt-hmac-confusion-jwks": no("its token must first be fetched with OAuth client credentials, which AEGIS cannot do"),
    "jwt-long-lifetime": jwt(r"jwt:long-life"),
    "jwt-missing-expiry": jwt(r"jwt:no-exp"),
    "jwt-weak-rsa-key": no("AEGIS does not try to factor small RSA keys"),
    "jwt-kid-ldap-injection": no("key names are tested against files, databases and commands, not directory services"),
    "jwt-jku-header-injection": no("needs a key server that the target can reach; AEGIS runs without one by default"),
    "jwt-jwks-issuer-injection": no("needs a key server that the target can reach"),
    "jwt-x5c-x5u-header-injection": no("AEGIS does not make certificates"),
    "jwt-rsa-pkcs1-forgery": no("signature forgery for small public exponents is not built"),
    "jwt-signature-malleability": no("AEGIS does not compare different spellings of one signature"),
    "jwt-jws-json-serialization": no("AEGIS sends compact tokens only"),
    "jwt-jwe-invalid-curve": no("encrypted tokens are not supported"),
    **{f"jwt-{x}": no(CLAIM) for x in ("claim-oversized-value", "claim-removal", "claim-special-chars", "claim-type-confusion", "timestamp-tampering", "scope-not-validated")},
    **{f"jwt-{x}": manual(RELAY) for x in ("apple-token-relay", "cross-service-relay", "facebook-token-relay", "google-token-relay", "microsoft-token-relay", "issuer-confusion", "issuer-not-validated")},
    # other services
    **{f"firebase-{x}": no(FIRE) for x in ("auth-config", "firestore-rules", "functions-exposure", "hosting-misconfiguration", "remote-config-exposure", "rtdb-rules", "storage-rules")},
    "grpc-misconfigurations": no("AEGIS does not speak gRPC"),
    "websocket-misconfigurations": no("AEGIS does not open WebSockets"),
    "llm-endpoint-misconfiguration": no("no tests for AI model endpoints"),
    "mcp-server-misconfiguration": no("no tests for MCP servers"),
    "oidc-authorization-server-posture": no("login provider settings are not reviewed"),
    "webhook-signature-bypass": no("webhook signatures are not tested"),
}
