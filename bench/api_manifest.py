"""All 119 challenges of cerberauth/api-vulns-challenges, one line each, so the score is always 'x of 119' and never 'x of the ones we picked'.
  wired        AEGIS scans the vulnerable and the fixed copy; `expect` is the family of finding that counts. AEGIS never sees `expect`.
  control      a secure API with nothing to find: AEGIS must stay quiet (no medium-or-higher finding about login or tokens)
  files        sample documents instead of a server: AEGIS' document reader (aegis lint) must report every weak one and none of the good ones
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


def files(bad, good):
    return {"status": "files", "bad": bad, "good": good, "seeds": []}


VICTIM = {"bearer": ["victim-secret-token"]}

MANIFEST = {
    # access control and authentication
    "api-zombie-version": wired(r"api:undeclared", G("/openapi.json"), G("/v2/users")),
    "auth-not-verified": wired(r"access:token-ignored", G("/"), bearer=["aegis-test-token"]),
    "auth-unauthenticated-endpoint": wired(r"access:api-anon", G("/account")),
    "bola-bfla-two-identities": wired(r"access:(bola|bfla|api-cross|write-bola)", G("/openapi.json"), G("/orders/{id}"), G("/admin/users"), bearer=["token-user-a", "token-user-b", "token-admin"]),
    "mass-assignment-readonly": wired(r"access:mass-assignment", G("/openapi.json"), P("/users", "name", "email"), G("/users/{id}")),
    # its container image leaves out the folder with the document that makes it weak; the README starts it from a folder that has it
    "discoverable": wired(r"api:openapi-public|exposed:/openapi", folder="static"),
    "exposed-files-base-path": wired(r"exposed:.*(\.env|\.bak|actuator|heapdump)|dirlist", G("/api/v1/items")),
    "rate-limit-missing": wired(r"ratelimit:login", P("/login", "username", "password"), P("/reset-password", "email"), P("/verify-otp", "code")),
    "response-sensitive-data-exposure": wired(r"api:sensitive|sensitive", G("/users/1"), G("/config")),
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
    "http-misconfigurations": wired(r"cors:|^cookie:", *[G(x) for x in ("/cookies/no-expiration", "/cookies/not-httponly", "/cookies/samesite-none", "/cookies/unsecure", "/headers/cors-wildcard", "/headers/csp-frame-ancestors", "/http-method-override")]),
    "http-trace-track-enabled": wired(r"methods:trace"),
    "http-weak-security-headers": wired(r"hdr:(csp-unsafe-inline|referrer-policy-unsafe|hsts-short|permissions-policy-missing):/(csp-unsafe-inline|hsts-short-max-age|permissions-policy-missing|referrer-policy-unsafe-url)",
                                        *[G(f"/{x}") for x in ("csp-unsafe-inline", "hsts-short-max-age", "permissions-policy-missing", "referrer-policy-unsafe-url")]),
    "verbose-errors-version-disclosure": wired(r"generator|crawl:error|disc:", G("/users"), G("/users/abc")),
    "graphql-misconfigurations": wired(r"graphql:"),
    "apollo": wired(r"graphql:", env=True, inside=4000),
    # proxies
    "nginx-alias-traversal": wired(r"alias|probe:traversal", G("/files/index.html"), env=True),
    "proxy-path-bypass": wired(r"access:path-bypass", G("/admin")),
    "proxy-client-ip-spoofing": wired(r"access:ip-spoof", G("/internal/admin")),
    "proxy-host-header-injection": wired(r"host:reflected", P("/password-reset", "email")),
    "proxy-cors-misconfiguration": wired(r"cors:(reflect|null)", G("/api/account")),
    "proxy-info-disclosure": wired(r"verbose|stack|crawl:error|exposed:(?!security)|dirlist", G("/error"), G("/actuator/health"), G("/static/")),
    "proxy-open-ssrf": wired(r"ssrf:probe", G("/fetch", "url")),
    "proxy-security-headers": wired(r"hdr:(clickjacking|x-content-type-options|referrer-policy)|disc:", G("/")),
    "proxy-cache-deception": wired(r"cache:deception", G("/account"), **VICTIM),
    "proxy-request-smuggling": wired(r"smuggling:", G("/")),
    "proxy-tls-misconfiguration": wired(r"tls:(accepts|legacy|weak)", scheme="https"),
    "tls-certificate-misconfiguration": wired(r"tls:expired", scheme="https"),
    "tls-http-accepted": wired(r"tls:(no-redirect|no-https)"),
    # caches
    "cache-deception-static-extension": wired(r"cache:deception", G("/profile"), **VICTIM),
    "cache-deception-static-directory": wired(r"cache:deception", G("/account"), **VICTIM),
    "cache-deception-delimiter": wired(r"cache:deception", G("/account"), **VICTIM),
    "cache-deception-normalization": wired(r"cache:deception", G("/account"), **VICTIM),
    "cache-poisoning-unkeyed-header": wired(r"cache:poisoning", G("/")),
    "cache-poisoning-unkeyed-input-impact": wired(r"cache:poisoning", G("/page"), G("/go"), G("/api/context")),
    "cache-sensitive-data-exposure": wired(r"auth:cache-control|cache:", G("/dashboard")),
    "cache-conditional-validators": wired(r"cache:validator", G("/resource")),
    "cache-control-directive-validation": wired(r"cache:conflict", G("/report")),
    "cache-cpdos-header-oversize": wired(r"cache:broken-for-all:header-size", G("/")),
    "cache-cpdos-meta-character": wired(r"cache:broken-for-all:character", G("/", "name")),
    "cache-cpdos-method-override": wired(r"cache:broken-for-all:method", G("/")),
    "cache-freshness-heuristic": wired(r"cache:error-kept", G("/transient")),
    "cache-key-explosion-dos": wired(r"cache:endless", G("/search", "q")),
    "cache-poisoning-fat-get": wired(r"cache:poisoning:body", G("/search", "q")),
    "cache-poisoning-key-collision": wired(r"cache:poisoning:address", G("/account"), G("/static/main.js")),
    "cache-poisoning-parameter-cloaking": wired(r"cache:poisoning:hidden-value", G("/greet", "id")),
    "cache-poisoning-request-smuggling": wired(r"smuggling:proved", G("/static/app.js"), G("/go", "to")),
    "cache-poisoning-url-parser-discrepancy": wired(r"cache:poisoning:address", G("/home"), G("/static/app.js")),
    "cache-stale-directive-bypass": wired(r"cache:stale-ignored", G("/")),
    "cache-vary-misconfiguration": wired(r"cache:vary", G("/home")),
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
    "jwt-long-lifetime": jwt(r"jwt:long-life"),
    "jwt-missing-expiry": jwt(r"jwt:no-exp"),
    "jwt-hmac-confusion-jwks": wired(r"jwt:key-confusion", G("/me"), oauth=("/oauth/token", "challenge-client", "challenge-client-secret")),        # the client the README hands out
    "jwt-weak-rsa-key": jwt(r"jwt:weak-rsa-key"),
    "jwt-kid-ldap-injection": jwt(r"jwt:kid-ldap"),
    "jwt-jku-header-injection": jwt(r"jwt:jku-injection"),
    "jwt-jwks-issuer-injection": jwt(r"jwt:issuer-injection"),
    "jwt-x5c-x5u-header-injection": jwt(r"jwt:x5[cu]-injection"),
    "jwt-rsa-pkcs1-forgery": jwt(r"jwt:low-exponent"),
    "jwt-signature-malleability": jwt(r"jwt:(malleable|short-signature)", G("/es256"), G("/hs256")),
    "jwt-jws-json-serialization": jwt(r"jwt:json-form", G("/me"), G("/admin")),
    "jwt-jwe-invalid-curve": jwt(r"jwt:jwe-", G("/me")),
    # `secret` is the signing secret the README hands out: these flaws can only be seen by someone who can sign a changed token
    "jwt-claim-oversized-value": jwt(r"jwt:claim-crash", G("/checkout"), secret="s3cr3t-dev-key"),          # gitleaks:allow - printed in the challenge's own README
    "jwt-claim-special-chars": jwt(r"jwt:claim-crash", G("/search"), secret="s3cr3t-dev-key"),              # gitleaks:allow
    "jwt-claim-type-confusion": jwt(r"jwt:claim-crash", G("/profile"), secret="s3cr3t-dev-key"),            # gitleaks:allow
    "jwt-timestamp-tampering": jwt(r"jwt:expired-accepted", G("/session"), secret="s3cr3t-dev-key"),        # gitleaks:allow
    "jwt-claim-removal": jwt(r"jwt:claim-removal", secret="claim-removal-dev-key"),                         # gitleaks:allow
    "jwt-scope-not-validated": jwt(r"jwt:scope-ignored", P("/orders", "item"), secret="scope-dev-key"),     # gitleaks:allow
    # `foreign` is a token of another service of the same login provider, which each challenge can print
    **{f"jwt-{x}-token-relay": wired(r"jwt:foreign-accepted", G("/"), bearer=["jwt-victim-app"], foreign="jwt-attacker-app") for x in ("apple", "facebook", "google", "microsoft")},
    "jwt-cross-service-relay": wired(r"jwt:foreign-accepted", G("/"), bearer=["jwt-service-b"], foreign="jwt-service-a"),
    "jwt-issuer-not-validated": jwt(r"jwt:foreign-accepted", foreign="other-issuer-jwt"),
    "jwt-issuer-confusion": wired(r"jwt:not-verified", G("/"), bearer=["jwt-issuer-b"]),
    # other services
    "grpc-misconfigurations": wired(r"grpc:", grpc=True),
    "websocket-misconfigurations": wired(r"ws:any-origin", G("/ws")),
    "llm-endpoint-misconfiguration": wired(r"llm:", P("/v1/chat/completions", "model", "messages")),
    "mcp-server-misconfiguration": wired(r"mcp:", P("/mcp")),
    "oidc-authorization-server-posture": wired(r"oidc:weak"),
    "webhook-signature-bypass": wired(r"webhook:signature", P("/webhooks/payments", "type", "amount")),
    "openapi-response-conformance": wired(r"openapi:answers-differ", G("/openapi.json")),
    "proxy-template-injection": wired(r"probe:ssti:header", G("/")),
    "proxy-rate-limit-bypass": wired(r"ratelimit:header-reset", P("/api/login", "username", "password")),
    "proxy-http2-authority-spoofing": wired(r"h2:two-names", G("/")),
    "proxy-waf-bypass": wired(r"waf:", G("/search", "q")),
    "tls-known-cves": wired(r"tls:(heartbleed|sslv2)", scheme="https"),
    "tls-weak-dh": wired(r"tls:weak-dh", scheme="https", env=True),
    # Firebase: `firebase` is the project data that every visitor's browser gets from such an app (the README prints it); `host` says where this imitation runs instead of Google's own addresses
    "firebase-auth-config": wired(r"firebase:accounts-weak", firebase={"api_key": "AIzaChallenge"}),
    "firebase-firestore-rules": wired(r"firebase:documents-open", firebase={"project": "demo-project"}),
    "firebase-functions-exposure": wired(r"firebase:function-|cors:reflect", G("/functions/api"), P("/functions/api", "q"), P("/functions/createUser", "data"), firebase={"project": "demo-project"}),
    "firebase-hosting-misconfiguration": wired(r"exposed:/?service-account|secret", G("/"), G("/__/firebase/init.json")),
    "firebase-remote-config-exposure": wired(r"firebase:settings-secrets", firebase={"api_key": "AIzaChallenge", "app_id": "1:123456789012:web:abc", "sender_id": "123456789012"}),
    "firebase-rtdb-rules": wired(r"firebase:database-open", firebase={"project": "demo-project", "database": "{base}"}),
    "firebase-storage-rules": wired(r"firebase:files-open", firebase={"bucket": "demo-project.appspot.com"}),
    # documents, not servers: AEGIS' document reader must report every file in the first list and none in the second
    "openapi-insecure-spec": files("specs/vulnerable/*.yaml", "specs/fixed/*.yaml"),
    "proxy-config-static-analysis": files("configs/*/vulnerable*", "configs/*/fixed*"),
}
