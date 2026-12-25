"""Which well-known product is this, and which version? Many products say so on a public page of their own. Reading it needs no login and changes nothing.
Every rule asks for wording that only that product uses, next to the number, so a page that answers everything cannot be mistaken for a product."""
from __future__ import annotations

import re

N = r"v?(\d+(?:\.\d+)+(?:-\d+)?)"
# (path, what must be on the page - group 1 is the version, vendor, product, friendly name). '/' also searches the response headers.
RULES = [
    ("/", r'"cluster_name"[\s\S]{0,400}?"number"\s*:\s*"' + N, "elastic", "elasticsearch", "Elasticsearch"),
    ("/", r"(?i)server: MiniServ/" + N, "webmin", "webmin", "Webmin"),
    ("/", r"(?i)server: Nexus/(\d+\.\d+\.\d+)", "sonatype", "nexus", "Sonatype Nexus"),
    ("/", r"(?i)server: CouchDB/" + N, "apache", "couchdb", "Apache CouchDB"),
    ("/", r"(?i)kbn-version: " + N, "elastic", "kibana", "Kibana"),
    ("/", r"(?i)liferay-portal: [^\n]{0,80}?(\d+\.\d+\.\d+)", "liferay", "liferay_portal", "Liferay Portal"),
    ("/", r'(?i)<div class="versionInfo">\s*Version ' + N + r"[^<]{0,40}(?:\(c\)|\|)[^<]{0,60}Cacti", "cacti", "cacti", "Cacti"),
    ("/", r'(?i)adminer\.org[\s\S]{0,300}?class=.version.>\s*' + N, "adminer", "adminer", "Adminer"),
    ("/api/status", r'"name":"kib[\s\S]{0,300}?"number":"' + N, "elastic", "kibana", "Kibana"),
    ("/api/health", r'"database"\s*:\s*"ok"[\s\S]{0,120}?"version"\s*:\s*"' + N, "grafana", "grafana", "Grafana"),
    ("/secure/Dashboard.jspa", r'(?i)content="JIRA"[\s\S]{0,3000}?name="ajs-version-number" content="' + N, "atlassian", "jira_server", "Atlassian Jira"),
    ("/solr/admin/info/system?wt=json", r'"solr-spec-version"\s*:\s*"' + N, "apache", "solr", "Apache Solr"),
    ("/login.jsp", r"Openfire, [^\d<]{0,20}" + N, "igniterealtime", "openfire", "Openfire"),
    ("/console/login/LoginForm.jsp", r"WebLogic Server Version: " + N, "oracle", "weblogic_server", "Oracle WebLogic Server"),
    ("/CHANGELOG.txt", r"^\s*Drupal (\d+\.\d+)", "drupal", "drupal", "Drupal"),
    ("/administrator/manifests/files/joomla.xml", r"(?i)joomla[\s\S]{0,900}?<version>" + N, "joomla", "joomla\\!", "Joomla"),
    ("/api/session/properties", r'"tag"\s*:\s*"v\d\.(\d+(?:\.\d+)+)"', "metabase", "metabase", "Metabase"),
    ("/config", r'"flink-version"\s*:\s*"' + N, "apache", "flink", "Apache Flink"),
    ("/api/v1/version", r'"package"\s*:\s*"Langflow[^}]{0,80}"version"\s*:\s*"' + N, "langflow", "langflow", "Langflow"),
    ("/api/v1/version", r'"version"\s*:\s*"' + N + r'"[^}]{0,80}"package"\s*:\s*"Langflow', "langflow", "langflow", "Langflow"),
    ("/rest/settings", r'"versionCli"\s*:\s*"' + N, "n8n", "n8n", "n8n"),
    ("/status.php", r'"versionstring"\s*:\s*"' + N + r'"[^}]{0,80}"productname"\s*:\s*"ownCloud', "owncloud", "owncloud_server", "ownCloud"),
    ("/webtools/control/main", r"(?i)Apache OFBiz[\s\S]{0,300}?Release\s*(?:release)?" + N, "apache", "ofbiz", "Apache OFBiz"),
    ("/geoserver/web/wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage", r"(?i)GeoServer[\s\S]{0,6000}?Version[\s\S]{0,120}?" + N, "osgeo", "geoserver", "GeoServer"),
    ("/phpmyadmin/README", r"phpMyAdmin[\s\S]{0,200}?Version " + N, "phpmyadmin", "phpmyadmin", "phpMyAdmin"),
    ("/aegis-no-such-page", r"<h3>Apache Tomcat/" + N, "apache", "tomcat", "Apache Tomcat"),
]
PATTERNS = [(re.escape(name) + r" version " + N, vendor, product, name) for _, _, vendor, product, name in RULES]


async def look(get, base: str) -> list[str]:
    """-> ['Elasticsearch version 1.4.2', ...]. `get` is the scope-checked request function."""
    out, pages = [], {}
    for path, rx, _, _, name in RULES:
        if path not in pages:
            r = await get(base + path)
            pages[path] = "" if r is None else "\n".join(f"{k}: {v}" for k, v in r.headers.items()) + "\n\n" + r.text[:300_000]
            if r is not None and r.status_code == 200 and path not in ("/", "/aegis-no-such-page"):
                pages[path] = r.text[:300_000]
        m = re.search(rx, pages[path], re.M)
        if m and f"{name} version {m.group(1)}" not in out:
            out.append(f"{name} version {m.group(1)}")
    return out
