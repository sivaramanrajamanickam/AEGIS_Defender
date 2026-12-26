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
    (r"^exposed:data:", _g("A page gives visitors settings, keys, a backup or an error report of the program.", "Keys and passwords found there open other systems.", "Developer / server admin", "1-2 hours",
        ["Take the page off the live site or ask for an administrator login.", "Change every key and password that was visible: assume that somebody copied it.", "Switch off debug mode on the live site.", "Look in the server log for who opened the page."], {}, ["Open the address in a private browser window: it must be refused"])),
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
    (r"^visitor:(script-changed|library-altered|new-parties)", _g("Something this site loads from outside is not what it was, or not what its author published.", "Outside scripts run with full access to your pages. If a provider is hacked, so are your visitors.", "Developer / whoever added the script", "1-2 hours",
        ["Find out who added the script and whether the change was announced.", "Compare the file with the provider's original.", "Lock it with an integrity value or keep your own copy.", "Remove outside scripts that nobody needs."],
        {"html": '<script src="https://cdn.example/lib@1.2.3/lib.js" integrity="sha384-..." crossorigin="anonymous"></script>'}, ["Run aegis visitor-check URL --remember look.json again: no change is reported"])),
    (r"^visitor:dns", _g("The name servers of the site changed.", "Whoever controls DNS controls where visitors and e-mail go.", "Domain owner", "1 hour",
        ["Ask everybody who manages the domain whether they made the change.", "If not: call the registrar, lock the domain, change the account's password and switch on two-step login.", "Check every DNS record."], {}, ["nslookup -type=NS YOURDOMAIN shows the expected servers"])),
    (r"^visitor:", _g("The page does something to visitors that they did not ask for.", "Visitors can lose passwords, card details or control of their computer, and search engines may block the site.", "Site owner / developer", "2-8 hours",
        ["Find the script or advert that the evidence names. Look in the page template, plugins, the tag manager and the advert account.", "Remove it. If an advert network delivered it, report it there.", "If nobody placed it on purpose, treat the site as hacked: change administrator passwords, update the CMS and plugins, compare the files with a clean copy.", "Allow scripts only from the places you need with a Content-Security-Policy."],
        {"general": "Content-Security-Policy: script-src 'self' https://cdn.example; frame-ancestors 'self'"}, ["Run aegis visitor-check URL on several days: the warning stays away"])),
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

WIN_SETTINGS = "Windows Security / Settings, or an elevated PowerShell. Test on one machine first."
KB += [
    (r"^malware:php-in-uploads|^malware:php-|^malware:htaccess|^malware:js-", _g("A file or script on the site matches a webshell / backdoor / skimmer pattern.",
        "Attackers use these to keep control of the server, steal customer data or card details, and host phishing pages.", "Developer + hosting admin (treat as an incident)", "2-8 hours",
        ["Do NOT just delete: copy the file offline for evidence, and take a snapshot/backup of the site.", "Put the site in maintenance mode if card data may be at risk.",
         "Find the entry point: outdated CMS/plugin, stolen FTP/admin password, vulnerable upload form. Check access logs around the file's modified time.",
         "Restore core/plugin files from clean vendor copies (WordPress: `wp core verify-checksums` and `wp plugin verify-checksums --all`), delete unknown files.",
         "Rotate ALL passwords and keys (hosting, FTP/SSH, database, CMS admins, API keys) and update the CMS/plugins.", "Tell the client: depending on the data involved they may have breach-notification duties (e.g. Malaysia PDPA)."],
        {"general": "# WordPress integrity check (WP-CLI)\nwp core verify-checksums\nwp plugin verify-checksums --all\nfind wp-content/uploads -name '*.php'   # should print nothing\n# stop PHP running in uploads (Apache .htaccess inside uploads/)\n<FilesMatch \"\\.(php|phtml|phar)$\">\n  Require all denied\n</FilesMatch>",
         "nginx": "location ~* ^/(wp-content/uploads|uploads|files)/.*\\.(php|phtml|phar)$ { deny all; }"},
        ["Re-run `aegis malware-scan` on the web root: no matches", "Compare file list with a clean backup / vendor checksums", "Check search engine results for injected spam pages (site:domain pills casino)"])),
    (r"^malware:(miner|skimmer|hidden-iframe|eval-atob|obfuscated|packer|charcode|ip-script|seo-spam)", _g("The pages served to visitors contain code that matches a malware / skimmer / hidden-content pattern.",
        "Visitors' browsers may be mining crypto, redirected, or have card details stolen at checkout.", "Developer + hosting admin (possible incident)", "2-8 hours",
        ["Open the page source around the evidence snippet and identify which script it belongs to.", "Compare the script with the original theme/plugin/library file; replace it with a clean copy.",
         "If it is in the database (e.g. injected into posts or widgets), search the database for the same snippet and clean it.", "Rotate credentials and update the CMS/plugins; see the webshell guide for investigating the entry point."],
        {}, ["View source again: the snippet is gone", "Test with a second scanner such as https://sitecheck.sucuri.net (free)"])),
    (r"^api:es-open|^api:mgmt:", _g("A database or management interface answers to anyone on the internet without a login.",
        "Anyone can read, change or delete the data, and these services are scanned for constantly: exposure usually leads to data theft or ransom within hours.", "Server admin", "30 min",
        ["Block the port at the firewall immediately.", "Bind the service to localhost / private network only.", "Enable authentication and TLS.", "Check logs for access from unknown addresses; assume the data was copied if it was open for long."],
        {"general": "sudo ufw deny 9200/tcp\n# elasticsearch.yml\nnetwork.host: 127.0.0.1\nxpack.security.enabled: true"}, ["curl -s https://YOURSITE:9200/ from outside returns nothing", "Re-run AEGIS"])),
    (r"^api:sensitive:|^api:personal:|^api:unauth:|^api:wp-users|^api:metrics", _g("An API endpoint returns data to anonymous visitors.",
        "Exposed APIs are the most common source of data leaks: customer lists, e-mails, tokens or internal data can be downloaded by anyone, often by simply changing an ID.", "Developer", "1-3 days",
        ["Decide: is this endpoint meant to be public? If not, require authentication.", "Add authorisation checks per object (a logged-in user may only read their own records).", "Return only needed fields; never password hashes, tokens or full personal data.",
         "Add rate limiting so data cannot be harvested.", "WordPress: restrict /wp-json/wp/v2/users to logged-in users."],
        {"wordpress": "add_filter('rest_endpoints', function($e){ unset($e['/wp/v2/users'], $e['/wp/v2/users/(?P<id>[\\d]+)']); return $e; });",
         "nginx": "location /metrics { allow 10.0.0.0/8; deny all; }", "node": "app.use('/api', requireAuth);  // then check ownership inside each handler"}, ["curl -i https://YOURSITE/api/... without a token returns 401/403"])),
    (r"^api:verbose-error", _g("Error pages show technical details (stack traces, SQL errors).", "They tell attackers the framework, file paths and database structure.", "Developer", "30 min",
        ["Switch the app to production mode / disable debug.", "Show a generic error page; log details privately."],
        {"php": "ini_set('display_errors', '0');  // php.ini: display_errors=Off", "node": "process.env.NODE_ENV = 'production'", "wordpress": "define('WP_DEBUG', false);"}, ["Trigger an error: only a generic page is shown"])),
    (r"^api:jwt", _g("Login tokens are weakly protected.", "Forged or never-expiring tokens let attackers impersonate users.", "Developer", "2 hours",
        ["Use RS256/ES256 or a long random HS256 secret.", "Always set exp and verify alg server-side; never accept alg=none."], {}, ["Decode token at jwt.io: exp present, alg strong"])),
    (r"^ratelimit:", _g("The site does not slow down or block repeated requests / failed logins.", "Attackers can guess passwords, reuse leaked credentials, scrape data or overload the site.", "Server admin + developer", "1-2 hours",
        ["Add a rate limit at the edge (CDN/WAF) and in the app for login and password reset.", "Lock or delay after 5 failed attempts per account and per IP; add CAPTCHA after repeated failures.", "Enable multi-factor authentication for admin accounts.", "WordPress: use a login limiter plugin (e.g. Limit Login Attempts Reloaded)."],
        {"nginx": "limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;\nlocation = /login { limit_req zone=login burst=5 nodelay; }", "cloudflare": "Security > WAF > Rate limiting rules: /login, 5 requests per minute per IP, action Block 10 min.",
         "node": "// npm i express-rate-limit\napp.use('/login', require('express-rate-limit')({ windowMs: 15*60*1000, max: 10 }));", "apache": "# mod_evasive or fail2ban jail for apache-auth"},
        ["Repeat 10 bad logins: you get 429/lockout/CAPTCHA"])),
    (r"^cloud:bucket-listable", _g("A cloud storage bucket lists all its files to anyone.", "Backups, uploads and customer files in public buckets are routinely found and downloaded by automated scanners.", "Cloud admin", "15 min",
        ["Block public access on the bucket / account level.", "Move genuinely public files to a separate bucket behind a CDN.", "Review the bucket contents and access logs; treat listed sensitive files as leaked.", "Rotate any keys found in the files."],
        {"general": "# AWS S3\naws s3api put-public-access-block --bucket NAME --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true\n# GCS\ngsutil iam ch -d allUsers gs://NAME\n# Azure: container access level -> Private"},
        ["Anonymous GET of the bucket URL returns AccessDenied"])),
    (r"^cloud:dangling-dns", _g("A DNS name still points to a cloud service that no longer exists.", "Anyone can claim that service name and then serve content on the client's own domain (phishing, malware, stolen cookies).", "DNS admin", "10 min",
        ["Delete the DNS record if the service is no longer used.", "Or re-create the resource in the client's own account.", "Audit DNS for other records pointing to retired services."], {"dns": "; delete the CNAME line, e.g.\nold.example.com.  CNAME  abandoned.herokuapp.com.   <- remove"}, ["dig CNAME old.example.com returns nothing"])),
    (r"^host:win:threat-active|^host:win:threat-unresolved", _g("Windows Defender reports malware on this computer.", "Malware may steal passwords, files and banking details or give an attacker remote control.", "Computer owner / IT", "1-4 hours",
        ["Disconnect the computer from the network.", "Windows Security > Virus & threat protection > Protection history: review and remove the threat.", "Run a Microsoft Defender Offline scan, then a full scan.", "Change passwords from a different, clean device.", "If it is a work/client machine, report it as a security incident."],
        {"general": "Start-MpWDOScan        # Defender Offline scan (reboots)\nStart-MpScan -ScanType FullScan"}, ["Protection history shows no active threats; full scan clean"])),
    (r"^host:win:firewall-off|^host:win:av-|^host:win:uac-|^host:win:smb|^host:win:rdp|^host:win:wdigest|^host:win:ntlmv1|^host:win:lsa-ppl|^host:win:llmnr|^host:win:netbios|^host:win:builtin-admin|^host:win:guest|^host:win:no-password|^host:win:autoplay|^host:win:ps-logging|^host:win:tpm|^host:win:secureboot", _g("A Windows security setting is weaker than recommended.", "Weak defaults are what attackers and worms rely on to spread or gain control.", "Computer owner / IT", "5-15 min each",
        ["Apply the matching command below from an elevated (Administrator) PowerShell.", "Reboot if prompted and re-run the audit to confirm."],
        {"general": "# Firewall on, all profiles\nSet-NetFirewallProfile -Profile Domain,Public,Private -Enabled True\n# Disable SMB1\nDisable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart\nSet-SmbServerConfiguration -EnableSMB1Protocol $false -Force\n# RDP: require NLA (or disable RDP)\nSet-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1\n# Defender real-time + tamper\nSet-MpPreference -DisableRealtimeMonitoring $false\nUpdate-MpSignature\n# UAC on\nSet-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1\n# WDigest off\nSet-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -Value 0\n# LLMNR off\nNew-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0"},
        ["Run `aegis host` again: the finding is gone"])),
    (r"^host:win:bitlocker-off", _g("The disk is not encrypted.", "A lost or stolen laptop gives away every file, saved password and logged-in session.", "Computer owner / IT", "30 min + encryption time",
        ["Back up important files.", "Settings > Privacy & security > Device encryption (or BitLocker for Pro).", "Save the recovery key to the Microsoft account or print it and store it safely - not on the same PC."],
        {"general": "Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -UsedSpaceOnly -RecoveryPasswordProtector -TpmProtector"}, ["manage-bde -status C: shows Protection On"])),
    (r"^host:(win|lnx):updates|^host:win:os-eol|^host:lnx:reboot|^host:lnx:no-auto", _g("The computer is missing security updates or runs an operating system that no longer receives them.", "Most real-world compromises use vulnerabilities that already have a patch.", "Computer owner / IT", "30-90 min",
        ["Install all pending updates and reboot.", "Turn on automatic updates.", "If the OS version is out of support, plan an upgrade (Windows 11 / a supported Linux release) or enrol in vendor Extended Security Updates."],
        {"general": "# Windows: Settings > Windows Update > Check for updates\n# Debian/Ubuntu\nsudo apt update && sudo apt upgrade -y && sudo apt install -y unattended-upgrades\n# RHEL/Fedora\nsudo dnf upgrade --refresh -y && sudo dnf install -y dnf-automatic && sudo systemctl enable --now dnf-automatic.timer"}, ["Windows Update shows 'You're up to date'; apt list --upgradable is empty"])),
    (r"^host:(win|lnx):conn-|^host:(win|lnx):listener-", _g("The computer has a suspicious open port or live network connection.", "This is where intruders and data leaks show up: an unexpected remote session, a backdoor port, or an unknown program talking to the internet.", "Computer owner / IT (urgent if unexplained)", "30-120 min",
        ["Identify the program (name/path in the evidence) and the remote address (whois / ipinfo). Is it something you or the user recognise?", "If legitimate: document it. If it should not be internet-facing: restrict it by firewall or VPN.",
         "If NOT legitimate: disconnect the network cable/Wi-Fi, do not reboot yet, take notes, run a malware scan, and change passwords from a clean device.", "Block the remote IP at the firewall and review logs for what it accessed."],
        {"general": "# Windows: who owns the connection\nGet-NetTCPConnection -State Established | Select RemoteAddress,RemotePort,OwningProcess | ForEach-Object { $_ | Add-Member Name (Get-Process -Id $_.OwningProcess).ProcessName -PassThru }\nBlock an IP: New-NetFirewallRule -DisplayName 'Block bad IP' -Direction Outbound -RemoteAddress 203.0.113.9 -Action Block\n# Linux\nsudo ss -tnp state established\nsudo ufw deny from 203.0.113.9"},
        ["Re-run `aegis host`: the connection/port is no longer reported", "From another machine: nmap -Pn -p- THIS_PC shows only intended ports"])),
    (r"^host:win:db-exposed|^host:win:port-exposed|^host:lnx:db-exposed|^host:lnx:port-exposed|^host:lnx:no-firewall|^host:win:share-everyone", _g("A service is reachable from the network that should not be.", "Open ports are the front door for attackers and worms.", "Computer owner / IT", "15-30 min",
        ["Stop/disable the service if unused.", "Otherwise bind it to localhost or restrict by firewall to the IPs that need it.", "Check logs for access from unknown addresses."],
        {"general": "# Windows: block inbound port 3306\nNew-NetFirewallRule -DisplayName 'Block 3306' -Direction Inbound -LocalPort 3306 -Protocol TCP -Action Block\n# Linux\nsudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw enable"}, ["nmap -Pn -p PORT THIS_PC from another machine: filtered/closed"])),
    (r"^host:win:(autorun|task|unquoted|many-admins)|^host:lnx:(suid|uid0|empty|etc-world|cron|docker)", _g("Something could let malware persist or an attacker gain higher privileges.", "Persistence and privilege-escalation weaknesses turn a small foothold into full control.", "Computer owner / IT", "30-60 min",
        ["Verify each item with its owner (what is it, who installed it, is it signed?).", "Remove or fix anything unexplained; quote service paths; fix file permissions."],
        {"general": "# Unquoted service path: add quotes around ImagePath in\nHKLM\\SYSTEM\\CurrentControlSet\\Services\\<name>\n# Linux: remove SUID bit / fix perms\nsudo chmod u-s /path/file ; sudo chmod o-w /etc/file"}, ["Re-run the audit"])),
    (r"^host:lnx:ssh|^host:lnx:sudo|^host:lnx:aslr|^host:lnx:icmp|^host:lnx:syncookies|^host:lnx:kptr|^host:lnx:protected|^host:lnx:no-", _g("A Linux hardening setting is weaker than recommended.", "Defence in depth: each setting limits what an attacker can do after a first foothold.", "Server admin", "10-20 min each",
        ["Back up the config file, apply the change, test a second SSH session BEFORE closing the first."],
        {"general": "# /etc/ssh/sshd_config.d/99-hardening.conf\nPermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n# then: sudo sshd -t && sudo systemctl reload ssh\n# /etc/sysctl.d/99-hardening.conf\nkernel.randomize_va_space=2\nnet.ipv4.conf.all.accept_redirects=0\nnet.ipv4.tcp_syncookies=1\nkernel.kptr_restrict=2\n# apply: sudo sysctl --system"}, ["sudo sshd -T | grep -i permitrootlogin", "Re-run aegis host"])),
    (r"^lynis:", _g("Lynis recommends a hardening change.", "Part of a broad hardening baseline.", "Server admin", "varies", ["Open the control link in the evidence/remediation text and apply the suggestion if it fits this server's role."], {}, ["Re-run lynis audit system"])),
]

KB += [
    (r"^vuln:", _g("The software installed on this system (or visible on the website) has publicly known security flaws (CVEs).",
        "Attackers scan the internet for these exact versions and use ready-made exploits. Software marked 'actively exploited' is being attacked right now (CISA list).", "Owner / IT / hosting admin", "15-60 min per product",
        ["Open the CVE list in the evidence and note the highest score and any marked EXPLOITED.", "Update the product to the latest supported release (Windows: the app's own updater, winget upgrade, or reinstall; Linux: apt/dnf upgrade; website: update the CMS/plugins or ask the host to upgrade PHP/web server).",
         "If you cannot update, uninstall it or restrict access (firewall/VPN) until you can.", "Remember a CVE may not apply to your configuration; the NVD page for each CVE lists the conditions. When unsure, update anyway."],
        {"general": "# Windows: update everything winget knows about\nwinget upgrade --all --include-unknown\n# Debian/Ubuntu\nsudo apt update && sudo apt upgrade -y\n# RHEL/Fedora\nsudo dnf upgrade --refresh -y"},
        ["Re-run the audit: the product no longer lists those CVEs", "Check the version: Windows Settings > Apps; Linux `apt policy PACKAGE`"])),
]

KB += [
    (r"^auth:cross:|^auth:anon-access", _g("A user (or a visitor) can open pages that belong to someone else or need a higher role.",
        "Broken access control is the number-one web weakness: customers can read each other's data, or ordinary users can reach admin tools, just by typing a URL.", "Developer", "1-3 days",
        ["Open the listed URL while signed in as the lower-privileged account and compare with the other account to confirm.", "Add a server-side check on EVERY request: is the user signed in, and do they own this record / hold the needed role?",
         "Do not rely on hiding menu links. Deny by default; add an allow rule per role.", "For ID-based URLs (/account?id=7) look up the record using the signed-in user's id, not the id in the URL.", "Log and alert on denied attempts."],
        {"node": "app.get('/account/:id', requireLogin, (req,res)=>{ if (req.user.id !== +req.params.id && !req.user.isAdmin) return res.sendStatus(403); ... })",
         "php": "if ($_SESSION['uid'] !== (int)$_GET['id'] && !is_admin()) { http_response_code(403); exit; }",
         "wordpress": "if ( ! current_user_can( 'manage_options' ) ) { wp_die( 'Forbidden', 403 ); }"},
        ["Repeat the request as the other account: HTTP 403/404 or a redirect to login", "Re-run AEGIS with the same accounts"])),
    (r"^auth:fixation|^auth:cookie|^auth:logout|^auth:cache", _g("The session (the 'you are logged in' cookie) is not handled safely.",
        "Weak session handling lets an attacker hijack an account: by planting a known session id, stealing a cookie, or reusing one after the user logged out.", "Developer", "2-4 hours",
        ["Create a NEW session id when a user logs in (regenerate the session).", "Set Secure, HttpOnly and SameSite=Lax on the session cookie.", "At logout destroy the session on the server, not just the browser cookie.", "Send Cache-Control: no-store on signed-in pages."],
        {"php": "session_regenerate_id(true);  // right after a successful login\nsession_set_cookie_params(['secure'=>true,'httponly'=>true,'samesite'=>'Lax']);",
         "node": "req.session.regenerate(()=>{ req.session.uid = user.id; });  // express-session\napp.use(session({cookie:{secure:true,httpOnly:true,sameSite:'lax'}}));",
         "wordpress": "Use a current WordPress; if a plugin handles login, update it. Add: add_action('send_headers', fn() => header('Cache-Control: no-store'));"},
        ["Log in twice: the SID cookie value differs each time", "After logout, replaying the old cookie returns the login page"])),
    (r"^probe:ssti", _g("Text from a visitor is run as a page template.", "An attacker can usually run any program on the server.", "Developer", "2-8 hours",
        ["Never build a template from a visitor's text: keep the template in a file and pass the text as a value.", "If people must write templates, use a language without logic (Mustache) or the engine's sandbox.", "Look at every option of the page (preview, custom format, webhook): often only one of them is unsafe."],
        {"php": "$twig->render('letter.html.twig', ['text' => $_POST['text']]);   // not createTemplate($_POST['text'])"}, ["Send {{7*7}}: the page must show {{7*7}}, not 49"])),
    (r"^probe:xxe", _g("The site reads XML in a way that lets the sender name files and addresses.", "An attacker can read files of the server and reach internal systems.", "Developer", "1-3 hours",
        ["Switch off document types (DTD) and external entities in the XML library.", "Update the XML library.", "Offer CSV or JSON for imports where possible."],
        {"php": "$xml = simplexml_load_string($data);   // never add LIBXML_NOENT or LIBXML_DTDLOAD"}, ["Import a file with a DOCTYPE line: it must be refused"])),
    (r"^probe:deser", _g("The site rebuilds program objects from data that a visitor can change.", "An attacker can run any program on the server.", "Developer", "2-8 hours",
        ["Read plain data only: yaml.safe_load, JSON. Never pickle, unserialize or yaml.load with data from outside.", "Sign data that has to travel through the browser."], {"php": "$x = json_decode($data, true);   // not unserialize($data)"}, ["Re-run AEGIS on a test copy"])),
    (r"^(ssrf:|probe:ssrf)", _g("A visitor can make the server open any address.", "The server becomes a bridge to internal systems, databases and the cloud provider's key service.", "Developer", "2-8 hours",
        ["Allow only addresses from a fixed list.", "Look the name up first and refuse private, loopback and link-local numbers in every spelling; do not follow redirects.", "Block the server's outgoing connections that it does not need."], {}, ["Give the page http://127.0.0.1/ and http://2130706433/: both must be refused"])),
    (r"^flow:", _g("A step, a price or an amount is decided in the browser instead of on the server.", "Customers can skip the payment, choose the price or lower a bill.", "Developer", "0.5-2 days",
        ["Look up prices on the server from the product number.", "Refuse amounts below 1.", "Keep the state of an order on the server and check it at the start of every step."], {}, ["Change the hidden price field in the browser's developer tools: the bill must not change"])),
    (r"^credentials:dump", _g("The site hands out a list of e-mail addresses with passwords.", "Everyone on the list can be attacked, also on other sites where they use the same password.", "Management + server admin", "today",
        ["Remove the file now and keep a copy as evidence.", "Find out in the server log who fetched it.", "Make the people on the list change their passwords, and tell them why.", "Check whether a law asks you to report it (in Malaysia: the Personal Data Protection Act)."], {}, ["The address answers 404 and is gone from search engines"])),
    (r"^(auth:accepts-leaked-password|credentials:)", _g("Accounts may use passwords that criminals already have on their lists.", "Criminals try leaked passwords first; such accounts fall within a few attempts.", "Developer", "0.5-1 day",
        ["Compare every new password with a list of leaked ones and refuse those (Pwned Passwords needs only the first five characters of a fingerprint).", "Ask for length (12 or more), not for special characters.", "Offer two-step verification, and require it for staff.", "Slow down repeated sign-in attempts."], {}, ["Try to sign up with password123: it must be refused"])),
    (r"^phish:", _g("A page asks for a password and looks like, or sends it to, somebody else.", "Hacked sites often host such a page without the owner knowing; visitors lose their passwords.", "Server admin", "today",
        ["If the page is not yours, take it offline and keep a copy as evidence.", "Look for other files changed on the same day, and change the server and FTP passwords.", "Warn the people who used the page."], {}, ["aegis phishing-check URL reports no sign any more"])),
    (r"^product:", _g("A ready-made program that runs beside the site is old, open to everybody, or both.", "Attackers have ready-made tools for known programs.", "Server admin", "1-4 hours",
        ["Update the program, or remove it when nobody needs it.", "Allow it only from your own network or behind a login."], {}, ["Open the address from outside: it must be refused"])),
    (r"^probe:traversal", _g("A page reads files from the server using a name taken from the link.", "Attackers read configuration files, passwords and source code, sometimes leading to full takeover.", "Developer", "1-2 hours",
        ["Never build a file path from a request value. Use a fixed list (id -> file) and reject anything else.", "Reject '..', absolute paths and encoded variants; resolve the final path and check it stays inside the intended folder.", "Run the web server account with the minimum file permissions."], {}, ["Request the page with ../../../../etc/passwd: it must be refused"])),
    (r"^probe:cmdi", _g("A page passes request values into an operating-system command.", "An attacker can run any command on the server.", "Developer", "2-4 hours",
        ["Do not use shell calls (system, exec, popen, backticks) with request values; use library functions.", "If a program must be run, pass arguments as a list (no shell) and validate each value against a strict allow-list.", "Run the app under an account that cannot do damage (no root, read-only file system where possible)."], {}, ["Retest with ; echo test appended: it must not be executed"])),
    (r"^probe:sqli", _g("A page passes user input straight into a database query.", "SQL injection lets an attacker read, change or delete the whole database, often including admin passwords.", "Developer", "1-3 days",
        ["Replace string-built queries with parameterised queries / prepared statements.", "Give the database account only the rights it needs.", "Hide database error messages from visitors.", "Rotate any credentials stored in that database if abuse is suspected."],
        {"php": "$st = $pdo->prepare('SELECT * FROM items WHERE id = ?'); $st->execute([$_GET['id']]);", "node": "db.query('SELECT * FROM items WHERE id = $1', [req.query.id])",
         "wordpress": "$wpdb->get_row( $wpdb->prepare( 'SELECT * FROM t WHERE id = %d', $id ) );"}, ["Appending ' to the parameter no longer shows an error", "Re-run AEGIS"])),
    (r"^probe:reflect", _g("Text typed into the address bar is printed back on the page without being made safe.", "An attacker can craft a link that runs their script in a victim's browser (cross-site scripting) and act as that user.", "Developer", "2-8 hours",
        ["HTML-escape every value placed in a page (use the framework's auto-escaping).", "Never build HTML by concatenating request values.", "Add a Content-Security-Policy without 'unsafe-inline'."],
        {"php": "echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');", "node": "// use a template engine with auto-escape (EJS <%= %>, Handlebars {{ }}); avoid res.send('<div>'+req.query.q)",
         "wordpress": "echo esc_html( $_GET['q'] );"}, ["View the page source: < and \" appear as &lt; and &quot;"])),
    (r"^probe:redirect", _g("A page forwards visitors to any address supplied in the link.", "Attackers use your trusted domain in phishing links that bounce victims to a fake site.", "Developer", "1 hour",
        ["Accept only relative paths or addresses from an allow-list for next/redirect/return parameters."], {"php": "$to = $_GET['next']; if (!preg_match('#^/[^/]#', $to)) $to = '/';", "node": "if (!/^\\/(?!\\/)/.test(next)) next = '/';"}, ["?next=https://example.org stays on your site"])),
    (r"^access:(bola|api-cross|write-bola|delete-bola)", _g("Records or functions can be reached by changing an id in the address, or by an account that should not have them (BOLA / IDOR).", "Any logged-in user may read or use other people's records (students, parents, orders, documents) just by counting ids or calling the API directly.", "Developer", "1-5 days",
        ["For EVERY request, check on the server that the signed-in user may access THAT record (owner id, class/teacher link, role) - not only in the interface.", "Apply the check in one shared place (middleware / policy class) so no endpoint is forgotten.", "Return 403/404 for records the user may not see.", "Use non-guessable ids (UUID) as an extra layer, never as the only protection.", "Add an automated test: user A requests user B's record and must be refused."],
        {"node": "const rec = await Student.findById(req.params.id);\nif (!rec || !(await can(req.user, 'read', rec))) return res.sendStatus(404);", "php": "if ($record->owner_id !== $currentUser->id && !$currentUser->can('view', $record)) { abort(404); }"},
        ["Log in as a low-privilege account and request another record's id: 403/404", "Re-run AEGIS with two accounts of different roles"])),
    (r"^access:mass-assignment", _g("The profile update accepts fields it should never allow a user to set (such as role).", "A normal user can make themselves an administrator or change protected fields.", "Developer", "2-6 hours",
        ["Accept only an allow-list of fields on update and ignore the rest.", "Never bind the request body directly onto the user/record object.", "Set role/permission fields only in admin-only code paths."],
        {"node": "const { nickname } = req.body; user.nickname = nickname;  // not Object.assign(user, req.body)", "php": "$user->update($request->only(['nickname']));"}, ["Sending {\"role\":\"admin\"} to the profile endpoint does not change the role"])),
    (r"^access:csrf", _g("A write request is accepted when it comes from another website with the visitor's cookie.", "A malicious web page can make a logged-in user's browser change their data without their knowledge.", "Developer", "2-6 hours",
        ["Require an anti-CSRF token (or a custom header) on every state-changing request and verify Origin/Referer.", "Set the session cookie SameSite=Lax or Strict, plus HttpOnly and Secure."],
        {"node": "app.use(csurf({ cookie: true }))  // or check req.headers.origin === 'https://yoursite'"}, ["A request with Origin https://evil.example is refused (403)"])),
    (r"^auth:enumeration", _g("The login page tells attackers whether a username exists.", "Attackers learn valid usernames, then guess passwords or phish those people.", "Developer", "1 hour",
        ["Return the same message, status code and response time for 'unknown user' and 'wrong password'.", "Apply the same rule to password-reset and sign-up forms."], {"node": "return res.status(401).json({ error: 'invalid credentials' });  // in both cases"}, ["Both cases return identical status and body"])),
    (r"^ssrf:", _g("The server fetches any web address a user gives it.", "Attackers can reach internal systems and cloud credentials through your server.", "Developer", "4-8 hours",
        ["Allow-list the exact hosts a feature may fetch.", "Resolve the name first and refuse private, loopback and link-local addresses (including 169.254.169.254).", "Do not follow redirects; limit response size and time."],
        {"node": "if (!ALLOWED_HOSTS.has(new URL(u).hostname)) return res.sendStatus(400);"}, ["Asking the feature to fetch http://127.0.0.1 or a cloud metadata address is refused"])),
    (r"^xss:runtime", _g("A page runs script supplied through the address (reflected or DOM-based cross-site scripting), proven in a real browser.", "An attacker's link can run code as the visitor: steal the session, act in their name, read their records.", "Developer", "2-8 hours",
        ["Never write untrusted text with innerHTML, document.write or eval: use textContent / framework bindings.", "HTML-escape on output on the server.", "Add a Content-Security-Policy without 'unsafe-inline'."],
        {"node": "el.textContent = decodeURIComponent(location.hash.slice(1));", "php": "echo htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');"}, ["The marker payload no longer runs", "Re-run AEGIS on the advanced profile"])),
    (r"^api:openapi-public", _g("The API description is public.", "It maps every endpoint, including admin and write operations, for attackers.", "Developer / server admin", "30 min",
        ["Serve the OpenAPI/Swagger file only to staff or partners (login or network restriction) in production."], {}, ["/openapi.json answers 401/403/404 to visitors"])),
    (r"^access:api-anon", _g("A data endpoint answers anyone, without logging in.", "Anyone on the internet can read this data with no account.", "Developer", "2-8 hours",
        ["Require authentication on the API endpoint itself, then an ownership/role check.", "If part of the data must stay public, return only that part."], {"node": "router.get('/api/students/:id', requireAuth, requireRole('teacher'), handler)"}, ["curl the endpoint with no cookie/token: 401"])),
    (r"^jwt:", _g("The login token is weak, too long-lived, carries sensitive claims or is accepted without a valid signature.", "A forged or stolen token gives access as any user for a long time, including administrators.", "Developer", "2-6 hours",
        ["Sign tokens with a long random secret (HS256) or a private key (RS256/ES256) and reject alg 'none'; pin the expected algorithm in the verify call.", "Give access tokens a short life (15-60 min) and use refresh tokens.", "Keep secrets and personal identifiers out of tokens.", "Prefer an HttpOnly, Secure, SameSite cookie over browser storage."],
        {"node": "jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] }) // never allow 'none'"}, ["A token with the signature removed is refused (401)", "Re-run AEGIS on the advanced profile"])),
    (r"^crawl:internal-ip", _g("A page shows an internal network address (such as 10.x, 192.168.x or 127.0.0.1).", "It tells attackers how your internal network is laid out and helps them aim server-side attacks.", "Developer", "30 min",
        ["Remove internal addresses from pages, scripts, error messages and headers.", "Use public host names in links; keep internal names in server-side configuration only."], {}, ["View the page source: no private addresses remain"])),
    (r"^crawl:error|^api:verbose", _g("Error pages show technical details (stack traces, SQL errors, file paths).", "They reveal the framework, code paths and database structure to attackers.", "Developer", "30 min",
        ["Turn off debug mode in production.", "Show a generic error page; log details privately."], {"php": "ini_set('display_errors','0');", "node": "process.env.NODE_ENV='production'", "wordpress": "define('WP_DEBUG', false);"}, ["Trigger an error: only a generic page is shown"])),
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
