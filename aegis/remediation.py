"""Remediation knowledge base: plain-language explanation + how to fix + how to verify.

guide_for(finding) -> dict(what, why, who, effort, steps, snippets{label: code}, verify)
Matching is by rule_id regex. Unknown findings fall back to the tool's own remediation text.
Snippets are templates: always test on staging first.
"""
from __future__ import annotations

import re

STACKS = ["nginx", "apache", "iis", "node", "php", "wordpress", "cloudflare", "dns", "general"]

HDR_NGINX = '''# inside the HTTPS server { } block
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
# then: sudo nginx -t && sudo systemctl reload nginx'''
HDR_APACHE = '''# enable once: sudo a2enmod headers   (put in the HTTPS <VirtualHost> or .htaccess)
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"
# then: sudo apachectl configtest && sudo systemctl reload apache2'''
HDR_IIS = '''<!-- web.config -->
<system.webServer>
  <httpProtocol>
    <customHeaders>
      <add name="Strict-Transport-Security" value="max-age=31536000; includeSubDomains" />
      <add name="Content-Security-Policy" value="default-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'self'" />
      <add name="X-Content-Type-Options" value="nosniff" />
      <add name="Referrer-Policy" value="strict-origin-when-cross-origin" />
      <add name="Permissions-Policy" value="camera=(), microphone=(), geolocation=()" />
      <remove name="X-Powered-By" />
    </customHeaders>
  </httpProtocol>
</system.webServer>'''
HDR_NODE = '''// npm install helmet
const helmet = require("helmet");
app.use(helmet({
  contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], frameAncestors: ["'self'"], objectSrc: ["'none'"] } },
  hsts: { maxAge: 31536000, includeSubDomains: true },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" },
}));'''
HDR_PHP = '''// top of a shared bootstrap file, before any output
header("Strict-Transport-Security: max-age=31536000; includeSubDomains");
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: strict-origin-when-cross-origin");
header("Content-Security-Policy: default-src 'self'; frame-ancestors 'self'; object-src 'none'");'''
HDR_CF = '''Cloudflare dashboard -> Rules -> Transform Rules -> Modify Response Header -> Add static headers
(one rule per header above) or SSL/TLS -> Edge Certificates -> HSTS -> Enable.'''
HDR_ALL = {"nginx": HDR_NGINX, "apache": HDR_APACHE, "iis": HDR_IIS, "node": HDR_NODE, "php": HDR_PHP, "cloudflare": HDR_CF}

CSP_NOTE = ("CSP can break pages that use inline scripts or third-party widgets. Deploy it first as "
            "Content-Security-Policy-Report-Only, watch the browser console for violations for a few days, then switch to enforcing.")


def _g(what, why, who, effort, steps, snippets=None, verify=None):
    return {"what": what, "why": why, "who": who, "effort": effort, "steps": steps,
            "snippets": snippets or {}, "verify": verify or []}


V_HDR = ["Run: curl -sI https://YOURSITE | grep -i -E 'strict-transport|content-security|x-content-type|referrer-policy|permissions-policy'",
         "Re-run the AEGIS scan; the finding should disappear.", "Optional second opinion: https://securityheaders.com"]

KB: list[tuple[str, dict]] = [
    (r"^hdr:strict-transport-security:missing", _g(
        "The site does not tell browsers to always use HTTPS (no HSTS header).",
        "A visitor on public Wi-Fi can be silently downgraded to HTTP and have their login or session stolen.",
        "Hosting / server admin", "15 min",
        ["Confirm every subdomain works over HTTPS (HSTS with includeSubDomains affects all of them).",
         "Add the Strict-Transport-Security header at the web server, using the snippet for your stack.",
         "Start with max-age=300 for a day if unsure, then raise to 31536000 (1 year)."],
        {k: HDR_ALL[k] for k in ("nginx", "apache", "iis", "node", "php", "cloudflare")}, V_HDR)),
    (r"^hdr:content-security-policy:missing", _g(
        "No Content-Security-Policy: the browser has no rules about which scripts may run on the page.",
        "If an attacker injects a script (XSS), nothing limits what it can do: steal logins, skim payment forms, redirect users.",
        "Developer + server admin", "1-4 hours (testing needed)",
        [CSP_NOTE, "Start with the default policy in the snippet; add the specific third-party domains your site really uses (analytics, fonts, payment).",
         "Remove inline <script> blocks or add per-request nonces so you can drop 'unsafe-inline'."],
        {k: HDR_ALL[k] for k in ("nginx", "apache", "iis", "node", "php", "cloudflare")}, V_HDR)),
    (r"^hdr:clickjacking", _g(
        "Other websites can embed this site inside a hidden frame.",
        "Attackers overlay invisible frames to trick users into clicking buttons (change password, transfer, like) without knowing.",
        "Server admin", "10 min",
        ["Send CSP frame-ancestors 'self' (modern) and X-Frame-Options: SAMEORIGIN (older browsers).",
         "If the site must be embedded on a partner site, list that partner in frame-ancestors instead of 'self'."],
        {"nginx": 'add_header X-Frame-Options "SAMEORIGIN" always;\nadd_header Content-Security-Policy "frame-ancestors \'self\'" always;',
         "apache": 'Header always set X-Frame-Options "SAMEORIGIN"\nHeader always set Content-Security-Policy "frame-ancestors \'self\'"',
         "iis": '<add name="X-Frame-Options" value="SAMEORIGIN" />  <!-- inside <customHeaders> in web.config -->',
         "node": 'app.use(require("helmet")({ frameguard: { action: "sameorigin" } }));', "php": 'header("X-Frame-Options: SAMEORIGIN");'}, V_HDR)),
    (r"^hdr:x-content-type-options", _g(
        "The browser may 'guess' file types instead of trusting the server.",
        "An uploaded text/image file could be interpreted as a script and executed.",
        "Server admin", "5 min", ["Add X-Content-Type-Options: nosniff to all responses."],
        {"nginx": 'add_header X-Content-Type-Options "nosniff" always;', "apache": 'Header always set X-Content-Type-Options "nosniff"',
         "iis": '<add name="X-Content-Type-Options" value="nosniff" />', "node": 'app.use(require("helmet")());', "php": 'header("X-Content-Type-Options: nosniff");'}, V_HDR)),
    (r"^hdr:referrer-policy", _g(
        "Full page addresses (which can contain tokens or IDs) are sent to other sites when users click links.",
        "Private URLs, password-reset tokens or search terms can leak to third parties.", "Server admin", "5 min",
        ["Add Referrer-Policy: strict-origin-when-cross-origin."],
        {"nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;', "apache": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
         "iis": '<add name="Referrer-Policy" value="strict-origin-when-cross-origin" />', "node": 'app.use(require("helmet")({ referrerPolicy: { policy: "strict-origin-when-cross-origin" } }));',
         "php": 'header("Referrer-Policy: strict-origin-when-cross-origin");'}, V_HDR)),
    (r"^hdr:permissions-policy", _g(
        "Browser features (camera, microphone, location) are not restricted for this site or embedded content.",
        "Low risk alone, but embedded third-party code could request sensitive features.", "Server admin", "5 min",
        ["Deny the features the site does not use."],
        {"nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;', "apache": 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"',
         "iis": '<add name="Permissions-Policy" value="camera=(), microphone=(), geolocation=()" />', "php": 'header("Permissions-Policy: camera=(), microphone=(), geolocation=()");'}, V_HDR)),
    (r"^hdr:csp:weak", _g("The CSP exists but allows unsafe-inline / unsafe-eval / wildcards, which cancels most of its protection.",
        "XSS attacks can still run injected scripts.", "Developer", "2-8 hours",
        ["Move inline scripts into files or add nonces (nonce-<random per request>).", "Remove 'unsafe-eval' by replacing eval()/new Function usage.", "Replace wildcard sources with the exact domains used.", CSP_NOTE],
        {}, ["Check the policy in https://csp-evaluator.withgoogle.com"])),
    (r"^hdr:hsts:short", _g("HSTS is on but expires too quickly to protect returning visitors.", "Protection lapses after a few days or weeks.", "Server admin", "5 min",
        ["Raise max-age to at least 15552000 (6 months); ideally 31536000."], {"nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'}, V_HDR)),
    (r"^cookie:", _g("A cookie is sent without the Secure, HttpOnly or SameSite protection flags.",
        "Session cookies without HttpOnly can be stolen by any injected script; without Secure they can travel over plain HTTP; without SameSite they enable cross-site request forgery.",
        "Developer", "30 min",
        ["Find where the cookie is created (framework session config is the usual place).", "Set Secure, HttpOnly and SameSite=Lax (Strict for admin areas).", "Log in again after deploying: existing cookies keep their old flags until they are re-issued."],
        {"php": "; php.ini\nsession.cookie_secure = 1\nsession.cookie_httponly = 1\nsession.cookie_samesite = Lax",
         "node": 'app.use(session({ cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));  // express-session',
         "nginx": "# reverse-proxy fallback (nginx >= 1.19.3)\nproxy_cookie_flags ~ secure httponly samesite=lax;",
         "apache": 'Header edit Set-Cookie ^(.*)$ "$1; Secure; HttpOnly; SameSite=Lax"',
         "iis": '<httpCookies httpOnlyCookies="true" requireSSL="true" />  <!-- system.web in web.config -->',
         "wordpress": "// wp-config.php\n@ini_set('session.cookie_httponly', true);\n@ini_set('session.cookie_secure', true);\ndefine('FORCE_SSL_ADMIN', true);"},
        ["curl -sI https://YOURSITE | grep -i set-cookie   # every session cookie should show Secure; HttpOnly; SameSite"])),
    (r"^tls:no-https", _g("The site is served over plain HTTP.", "Everything (including passwords and form data) can be read or altered on the network. Browsers label the site 'Not secure'.",
        "Hosting / server admin", "30 min",
        ["Get a free certificate from Let's Encrypt (or your host's one-click SSL).", "Install it, then redirect all HTTP to HTTPS (see the redirect finding)."],
        {"nginx": "sudo apt install certbot python3-certbot-nginx\nsudo certbot --nginx -d example.com -d www.example.com",
         "apache": "sudo apt install certbot python3-certbot-apache\nsudo certbot --apache -d example.com -d www.example.com",
         "cloudflare": "SSL/TLS -> Overview -> set mode to Full (strict) after installing an origin certificate.",
         "iis": "Use win-acme (https://www.win-acme.com) to issue and auto-renew a Let's Encrypt certificate for the IIS site."},
        ["Open https://YOURSITE in a browser: padlock, no warning.", "Re-run AEGIS."])),
    (r"^tls:no-redirect", _g("Visiting http:// does not forward to https://.", "Users who type the bare domain stay on an unprotected connection.", "Server admin", "10 min",
        ["Add a 301 redirect for port 80 to the HTTPS URL.", "Then enable HSTS so browsers stop trying HTTP."],
        {"nginx": "server {\n  listen 80;\n  server_name example.com www.example.com;\n  return 301 https://$host$request_uri;\n}",
         "apache": "<VirtualHost *:80>\n  ServerName example.com\n  Redirect permanent / https://example.com/\n</VirtualHost>",
         "iis": '<rule name="HTTPS redirect" stopProcessing="true"><match url="(.*)" /><conditions><add input="{HTTPS}" pattern="off" /></conditions>\n  <action type="Redirect" url="https://{HTTP_HOST}/{R:1}" redirectType="Permanent" /></rule>  <!-- URL Rewrite module -->',
         "cloudflare": "SSL/TLS -> Edge Certificates -> Always Use HTTPS = On"},
        ["curl -sI http://YOURSITE | head -3   # expect 301 and Location: https://..."])),
    (r"^tls:(cert-invalid|expired|expiring)", _g("The TLS certificate is invalid, expired or about to expire.", "Browsers show a full-page warning; customers leave and attackers can impersonate the site.",
        "Hosting / server admin", "20 min",
        ["Renew or reissue the certificate with the full chain and correct hostnames (include www and apex).", "Automate renewal so it never lapses again."],
        {"nginx": "sudo certbot renew --dry-run   # confirms auto-renewal works\nsystemctl list-timers | grep certbot",
         "general": "openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null | openssl x509 -noout -dates -subject -issuer"},
        ["openssl command above shows a future notAfter date", "Re-run AEGIS"])),
    (r"^tls:(accepts-TLSv1|legacy)", _g("The server still accepts outdated TLS 1.0/1.1.", "Old protocols have known weaknesses and fail PCI-DSS; some attacks downgrade connections to them.",
        "Server admin", "15 min", ["Allow only TLS 1.2 and 1.3.", "Check that very old clients you must support (Windows XP, Android 4) are not required."],
        {"nginx": "ssl_protocols TLSv1.2 TLSv1.3;", "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
         "iis": "Use IIS Crypto (free, Nartac) -> Templates -> 'Best Practices' -> Apply, then reboot.", "cloudflare": "SSL/TLS -> Edge Certificates -> Minimum TLS Version = 1.2"},
        ["nmap --script ssl-enum-ciphers -p 443 YOURSITE   # no TLSv1.0 / TLSv1.1 listed"])),
    (r"^disc:(server|x-powered-by|x-aspnet|x-generator|generator)", _g("The site advertises exact software versions.", "Attackers pick ready-made exploits for that exact version.",
        "Server admin / developer", "10 min", ["Hide version banners; this is hygiene, the real fix is keeping software patched."],
        {"nginx": "server_tokens off;", "apache": "ServerTokens Prod\nServerSignature Off", "php": "; php.ini\nexpose_php = Off",
         "node": 'app.disable("x-powered-by");', "iis": '<security><requestFiltering removeServerHeader="true" /></security>  <!-- + <remove name="X-Powered-By" /> -->',
         "wordpress": "// functions.php of your child theme\nremove_action('wp_head', 'wp_generator');"},
        ["curl -sI https://YOURSITE | grep -i -E 'server|x-powered'"])),
    (r"^exposed:/\.git", _g("The site's Git repository is downloadable.", "Anyone can rebuild your full source code and history, which often contains passwords and API keys.",
        "Developer + server admin", "1 hour (+ credential rotation)",
        ["Remove the .git folder from the web root and deploy from a build artifact instead of git pull.", "Block dotfiles at the web server (snippet).",
         "Assume anything ever committed is exposed: rotate database passwords, API keys, JWT secrets.", "Check access logs for earlier downloads of /.git/."],
        {"nginx": "location ~ /\\.(?!well-known) { deny all; return 404; }", "apache": '<FilesMatch "^\\.(?!well-known)">\n  Require all denied\n</FilesMatch>\nRedirectMatch 404 /\\.git',
         "general": "# find leaked secrets in history\ngitleaks detect --source . --redact"}, ["curl -s -o /dev/null -w '%{http_code}' https://YOURSITE/.git/config   # expect 403/404"])),
    (r"^exposed:/\.env|exposed:/wp-config|exposed:/config\.php|exposed:/\.htpasswd", _g("A configuration file containing secrets is publicly downloadable.", "Database passwords and API keys are directly exposed; an attacker can log in to your database or services.",
        "Server admin + developer", "1 hour (+ rotation)",
        ["Delete the public copy or move it above the web root.", "Block it at the web server (snippet).", "Rotate EVERY secret in the file now: DB password, app key, mail/API credentials.", "Review logs for access to this file."],
        {"nginx": "location ~ /\\.(?!well-known) { deny all; return 404; }\nlocation ~* \\.(bak|old|sql|swp|orig|~)$ { deny all; return 404; }",
         "apache": '<FilesMatch "(^\\.|\\.(bak|old|sql|swp|orig)$|~$)">\n  Require all denied\n</FilesMatch>', "iis": '<requestFiltering><hiddenSegments><add segment=".env" /></hiddenSegments></requestFiltering>'},
        ["curl -sI https://YOURSITE/.env | head -1   # expect 403/404"])),
    (r"^exposed:/(backup|dump)\.sql", _g("A database dump is downloadable.", "All customer/user data can be stolen.", "Server admin", "30 min (+ breach assessment)",
        ["Delete it and move backups outside the web root.", "Treat as a data breach: check logs, rotate DB credentials, consider notification duties (e.g. PDPA/GDPR)."],
        {"nginx": "location ~* \\.(sql|bak|old|zip|tar|gz)$ { deny all; return 404; }"}, ["Re-request the URL: expect 404/403"])),
    (r"^exposed:/(phpinfo|info)\.php", _g("A phpinfo() page is public.", "It reveals paths, modules and settings that help attackers.", "Developer", "5 min", ["Delete the file."], {"general": "rm /var/www/html/phpinfo.php"}, ["Request returns 404"])),
    (r"^exposed:/(server-status|server-info)", _g("Apache status page is public.", "Shows live URLs and visitor IPs.", "Server admin", "10 min", ["Restrict to localhost or your admin IP."],
        {"apache": "<Location /server-status>\n  Require ip 127.0.0.1\n</Location>"}, [])),
    (r"^exposed:/actuator", _g("Spring Boot management endpoints are public.", "/env, /heapdump and similar leak secrets and memory contents.", "Developer", "30 min",
        ["Expose only health publicly; put the rest behind authentication or an internal network.", "Rotate secrets if /env or /heapdump was reachable."],
        {"general": "# application.properties\nmanagement.endpoints.web.exposure.include=health\nmanagement.endpoint.health.show-details=never"}, ["curl -s https://YOURSITE/actuator/env  -> 404/401"])),
    (r"^exposed:/(phpmyadmin|adminer)", _g("A database admin console is reachable from the internet.", "Attackers brute-force logins and exploit old versions.", "Server admin", "30 min",
        ["Restrict by IP or VPN, or remove it from the server.", "Use SSH tunnel for occasional access."],
        {"nginx": "location /phpmyadmin/ {\n  allow 203.0.113.10;   # your office IP\n  deny all;\n}", "apache": "<Location /phpmyadmin>\n  Require ip 203.0.113.10\n</Location>"}, [])),
    (r"^exposed:/(swagger|openapi|api-docs)", _g("API documentation is public.", "Reveals every endpoint including admin/internal ones.", "Developer", "20 min",
        ["Disable in production or require authentication.", "Review the listed endpoints for ones that should not exist publicly."], {}, [])),
    (r"^exposed:/xmlrpc", _g("WordPress XML-RPC is enabled.", "Used for password-guessing amplification and DDoS pingbacks.", "WordPress admin", "5 min",
        ["Disable it unless an app (Jetpack, mobile app) needs it."],
        {"wordpress": "// functions.php\nadd_filter('xmlrpc_enabled', '__return_false');", "nginx": "location = /xmlrpc.php { deny all; }", "apache": '<Files xmlrpc.php>\n  Require all denied\n</Files>'}, [])),
    (r"^exposed:", _g("A file or page that should not be public is accessible.", "Internal files leak code, configuration or data.", "Server admin", "30 min",
        ["Remove it from the web root or block it at the server.", "Rotate any credentials it contained."], {"nginx": "location ~ /\\.(?!well-known) { deny all; }"}, ["Re-request the URL: expect 403/404"])),
    (r"^dirlist", _g("Folder contents are browsable.", "Visitors can download every file in the folder, including ones never linked.", "Server admin", "5 min", ["Turn directory listing off."],
        {"nginx": "autoindex off;", "apache": "Options -Indexes", "iis": '<directoryBrowse enabled="false" />  <!-- system.webServer -->'}, ["Open the folder URL: expect 403/404, not a file list"])),
    (r"^cors:", _g("Cross-origin sharing (CORS) is too permissive.", "Any website a logged-in user visits could read private data from this site.", "Developer", "30 min",
        ["Replace reflected/wildcard origins with a fixed allowlist.", "Never combine credentials with a wildcard or reflected origin."],
        {"node": 'app.use(require("cors")({ origin: ["https://app.example.com"], credentials: true }));',
         "nginx": 'map $http_origin $cors_ok { default ""; "https://app.example.com" $http_origin; }\nadd_header Access-Control-Allow-Origin $cors_ok always;'},
        ["curl -sI -H 'Origin: https://evil.example' https://YOURSITE/api/x | grep -i access-control   # should not echo evil.example"])),
    (r"^js:sourcemap", _g("JavaScript source maps are public.", "Readable original source, comments and internal paths help attackers find bugs.", "Developer", "15 min",
        ["Disable source map generation for production builds, or delete .map files from the server."],
        {"general": "// webpack.config.js\ndevtool: false\n// vite.config.js\nbuild: { sourcemap: false }", "nginx": "location ~* \\.map$ { deny all; return 404; }"}, ["Request the .map URL: expect 404"])),
    (r"^lib:", _g("An outdated JavaScript library with known vulnerabilities is loaded.", "Known XSS/prototype-pollution bugs may be exploitable by anyone.", "Developer", "1-2 hours (regression testing)",
        ["Upgrade to a current supported version (jQuery 3.7+, Bootstrap 5, lodash 4.17.21+).", "If it comes from a WordPress theme/plugin, update that theme/plugin instead of editing files.", "Test the pages that use it; add SRI if loaded from a CDN."],
        {"general": "npm install jquery@3 lodash@4.17.21 bootstrap@5\n# CDN with integrity: generate the hash\ncurl -s https://code.jquery.com/jquery-3.7.1.min.js | openssl dgst -sha384 -binary | openssl base64 -A"},
        ["View page source: library file name shows the new version", "Re-run AEGIS"])),
    (r"^secret:", _g("A secret-looking value is present in public JavaScript/HTML.", "Anything in browser code is public. A live key lets attackers use your cloud account, payments or data.", "Developer", "1-3 hours",
        ["Decide: is it really a secret? (Google Maps/Firebase web keys are meant to be public but MUST be restricted by HTTP referrer/API.)",
         "If secret: revoke and rotate it now, then move the call to your server/backend.", "Check provider logs for misuse since the key was published.", "Add secret scanning to CI (gitleaks) so it cannot recur."],
        {"general": "# scan the repo and history\ngitleaks detect --source . --redact\n# purge from git history after rotating\ngit filter-repo --replace-text secrets.txt"}, ["Search deployed JS for the old value: no matches"])),
    (r"^html:mixed-content", _g("An HTTPS page loads resources over HTTP.", "Browsers block or warn, and attackers can alter those resources.", "Developer", "20 min",
        ["Change http:// resource URLs to https:// (or relative URLs).", "Add 'upgrade-insecure-requests' to the CSP as a safety net."], {"nginx": "add_header Content-Security-Policy \"upgrade-insecure-requests\" always;"}, ["Browser console shows no mixed-content warnings"])),
    (r"^html:no-sri", _g("A third-party script/stylesheet is loaded without an integrity check.", "If that third party is hacked, the malicious code runs on your site.", "Developer", "15 min",
        ["Add integrity and crossorigin attributes, or host the file yourself."],
        {"general": '<script src="https://cdn.example.com/lib.js" integrity="sha384-BASE64HASH" crossorigin="anonymous"></script>\n# hash:\ncurl -s https://cdn.example.com/lib.js | openssl dgst -sha384 -binary | openssl base64 -A'}, [])),
    (r"^html:no-csrf", _g("A POST form shows no anti-CSRF token (may be handled another way).", "Without CSRF protection another site can submit actions as the logged-in user.", "Developer", "30 min",
        ["Check whether the framework adds tokens automatically (Django, Laravel, Rails do).", "Otherwise add a per-session token and SameSite=Lax cookies."], {"php": "// Laravel\n@csrf   // inside every <form method=post>"}, ["Replay the POST without the token: expect 403"])),
    (r"^html:form-http|^html:pw-get", _g("A form sends data insecurely.", "Credentials/data are exposed in transit or in URLs and logs.", "Developer", "15 min", ["Use https:// action URLs and method=POST for any password field."], {}, [])),
    (r"^dns:spf", _g("SPF email protection is missing or too permissive.", "Criminals can send emails that appear to come from your client's domain (phishing, invoice fraud).", "DNS admin", "20 min",
        ["List every service that sends mail for the domain.", "Publish ONE TXT record at the domain apex ending with ~all or -all."],
        {"dns": 'example.com.  TXT  "v=spf1 include:_spf.google.com include:sendgrid.net ~all"'}, ["nslookup -type=TXT example.com"])),
    (r"^dns:dmarc", _g("DMARC is missing or only monitoring.", "Spoofed email is delivered; no visibility into abuse.", "DNS admin", "30 min + 2-4 weeks monitoring",
        ["Publish p=none with reporting, review reports for 2-4 weeks, fix legitimate senders, then move to quarantine and reject."],
        {"dns": '_dmarc.example.com.  TXT  "v=DMARC1; p=none; rua=mailto:dmarc@example.com"\n# later\n_dmarc.example.com.  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'}, ["nslookup -type=TXT _dmarc.example.com"])),
    (r"^dns:caa", _g("No CAA record limits who may issue certificates.", "Minor hardening: stops rogue certificate issuance by other CAs.", "DNS admin", "5 min", ["Add CAA for your CA."],
        {"dns": 'example.com.  CAA  0 issue "letsencrypt.org"'}, [])),
    (r"^methods:", _g("Unneeded HTTP methods (TRACE/PUT/DELETE) are enabled.", "Can enable cross-site tracing or unauthorised uploads on misconfigured servers.", "Server admin", "10 min",
        ["Allow only GET, HEAD, POST unless the app needs more."],
        {"nginx": "if ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }", "apache": "TraceEnable off\n<LimitExcept GET POST HEAD>\n  Require all denied\n</LimitExcept>"}, ["curl -X TRACE -I https://YOURSITE  -> 405/403"])),
    (r"^graphql:", _g("GraphQL introspection is enabled for anonymous users.", "Attackers get a complete map of your API.", "Developer", "10 min", ["Disable introspection in production."],
        {"node": "new ApolloServer({ typeDefs, resolvers, introspection: false })"}, [])),
    (r"^nmap:exposed", _g("A database/admin service is reachable from the internet.", "Direct attack surface for brute force and exploits; databases should never be public.", "Server / network admin", "30 min",
        ["Bind the service to localhost or private network.", "Firewall the port to only the IPs that need it.", "Rotate credentials if it was open for long."],
        {"general": "sudo ufw deny 3306/tcp   # example: MySQL\nsudo ufw allow from 203.0.113.10 to any port 22\n# MySQL: bind-address = 127.0.0.1   Redis: bind 127.0.0.1 + requirepass"},
        ["nmap -Pn -p 3306,5432,6379,27017 YOURSITE   # all closed/filtered from outside"])),
    (r"^trivy:", _g("A project dependency has a known vulnerability.", "Public exploits may exist for the vulnerable version.", "Developer", "1-4 hours",
        ["Upgrade to the fixed version shown in the evidence.", "Run tests; if no fix exists, apply the vendor workaround or replace the package."],
        {"general": "npm audit fix        # Node\npip install -U PACKAGE   # Python\ncomposer update vendor/package   # PHP"}, ["Re-run trivy fs . : the CVE is gone"])),
    (r"^kev:", _g("The detected software is associated with a vulnerability that attackers are actively exploiting (CISA KEV).",
        "Exploitation is happening in the wild right now for this product family.", "Server admin / developer", "Depends: patch window",
        ["Confirm the exact installed version.", "Compare against the affected versions in the linked CISA entry.", "Apply the vendor patch or mitigation immediately if affected."], {}, ["Version is outside the affected range or patched"])),
]
KB = [(re.compile(rx), g) for rx, g in KB]


def guide_for(f: dict) -> dict:
    rid = f.get("rule_id", "") or ""
    for rx, g in KB:
        if rx.search(rid):
            return g
    return _g(f.get("description") or f.get("title", ""), f.get("impact") or "See evidence.", "Developer / server admin", "varies",
              [f["remediation"]] if f.get("remediation") else ["Review the evidence and the referenced CVE/CWE; apply vendor guidance."], {}, ["Re-run the AEGIS scan after the change."])


HEADER_RULES = re.compile(r"^hdr:")


def bundle_for(root_cause: str, findings: list[dict]) -> dict | None:
    """'Fix once, resolve many': a combined snippet for a whole root-cause group."""
    if root_cause.startswith("Missing / weak browser security headers"):
        return {"title": "All security headers in one change", "snippets": {k: v for k, v in HDR_ALL.items()}, "note": CSP_NOTE}
    return None


CLIENT_NOTES = {
    "critical": "Fix immediately (same day). Attackers can likely exploit this with little effort.",
    "high": "Fix this week. Real risk of account takeover or data exposure.",
    "medium": "Plan in the next maintenance window (within a month).",
    "low": "Hardening item; schedule with routine work.",
    "info": "For awareness; no action required.",
}
