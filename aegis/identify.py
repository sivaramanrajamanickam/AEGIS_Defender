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
    ("/secure/Dashboard.jspa", r'(?i)<body id="jira"[^>]{0,400}data-version="' + N, "atlassian", "jira_server", "Atlassian Jira"),
    ("/", r"(?i)server: ScreenConnect/" + N, "connectwise", "screenconnect", "ConnectWise ScreenConnect"),
    ("/", r"(?i)airflow[\s\S]{0,60000}?Version:\s*(?:<a[^>]{0,200}>\s*)?" + N, "apache", "airflow", "Apache Airflow"),
    ("/solr/admin/info/system?wt=json", r'"solr-spec-version"\s*:\s*"' + N, "apache", "solr", "Apache Solr"),
    ("/login.jsp", r"Openfire, [^\d<]{0,20}" + N, "igniterealtime", "openfire", "Openfire"),
    ("/console/login/LoginForm.jsp", r"WebLogic Server Version: " + N, "oracle", "weblogic_server", "Oracle WebLogic Server"),
    ("/CHANGELOG.txt", r"^\s*Drupal (\d+\.\d+)", "drupal", "drupal", "Drupal"),
    ("/administrator/manifests/files/joomla.xml", r"(?i)joomla[\s\S]{0,900}?<version>" + N, "joomla", "joomla\\!", "Joomla"),
    ("/api/session/properties", r'"tag"\s*:\s*"v\d\.(\d+(?:\.\d+)+)"', "metabase", "metabase", "Metabase"),
    ("/config", r'"flink-version"\s*:\s*"' + N, "apache", "flink", "Apache Flink"),
    ("/versions", r'"core"\s*:\s*"' + N + r'"[^}]{0,60}"gremlin"', "apache", "hugegraph", "Apache HugeGraph"),
    ("/api/v1/version", r'"package"\s*:\s*"Langflow[^}]{0,80}"version"\s*:\s*"' + N, "langflow", "langflow", "Langflow"),
    ("/api/v1/version", r'"version"\s*:\s*"' + N + r'"[^}]{0,80}"package"\s*:\s*"Langflow', "langflow", "langflow", "Langflow"),
    ("/rest/settings", r'"versionCli"\s*:\s*"' + N, "n8n", "n8n", "n8n"),
    ("/status.php", r'"versionstring"\s*:\s*"' + N + r'"[^}]{0,80}"productname"\s*:\s*"ownCloud', "owncloud", "owncloud_server", "ownCloud"),
    ("/webtools/control/main", r"(?i)Apache OFBiz[\s\S]{0,300}?Release\s*(?:release)?" + N, "apache", "ofbiz", "Apache OFBiz"),
    ("/geoserver/web/wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage", r"(?i)GeoServer[\s\S]{0,6000}?Version[\s\S]{0,120}?" + N, "osgeo", "geoserver", "GeoServer"),
    ("/phpmyadmin/README", r"phpMyAdmin[\s\S]{0,200}?Version " + N, "phpmyadmin", "phpmyadmin", "phpMyAdmin"),
    ("/aegis-no-such-page", r"<h3>Apache Tomcat/" + N, "apache", "tomcat", "Apache Tomcat"),
]
# Products that are often attacked and do NOT show their number. AEGIS names them and lists what a person has to compare with the version in the product's own "About" page.
NAMED = [
    ("/", r"(?i)x-powered-by: Craft CMS", "craftcms", "craft_cms", "Craft CMS"),
    ("/users/sign_in", r'(?i)content="GitLab" property="og:site_name"|property="og:site_name" content="GitLab"|<meta content="GitLab', "gitlab", "gitlab", "GitLab"),
    ("/login", r"(?i)<title>[^<]{0,40}Airflow[^<]{0,20}</title>", "apache", "airflow", "Apache Airflow"),
    ("/login/", r"(?i)<title>[^<]{0,40}Superset[^<]{0,20}</title>", "apache", "superset", "Apache Superset"),
    ("/CFIDE/administrator/index.cfm", r"(?i)<title>[^<]{0,20}ColdFusion Administrator", "adobe", "coldfusion", "Adobe ColdFusion"),
    ("/", r"(?i)server: GoAhead", "embedthis", "goahead", "GoAhead web server"),
    ("/", r"(?i)<title>[^<]{0,40}Zimbra Web Client", "synacor", "zimbra_collaboration_suite", "Zimbra"),
    ("/", r"(?i)MicrosoftSharePointTeamServices:", "microsoft", "sharepoint_server", "Microsoft SharePoint"),
    ("/vpn/index.html", r"(?i)<title>\s*(?:NetScaler|Citrix) (?:AAA|Gateway|Access Gateway)", "citrix", "netscaler_application_delivery_controller", "Citrix NetScaler"),
    ("/global-protect/login.esp", r"(?i)<title>\s*GlobalProtect Portal", "paloaltonetworks", "pan-os", "Palo Alto PAN-OS"),
    ("/remote/login", r"(?i)/remote/(?:login|fgt_lang)[\s\S]{0,20000}?(?:fortinet|ftnt|launchFortiClient)", "fortinet", "fortios", "Fortinet FortiGate"),
    ("/dana-na/auth/url_default/welcome.cgi", r"(?i)/dana-na/[\s\S]{0,20000}?(?:Ivanti|Pulse)", "ivanti", "connect_secure", "Ivanti Connect Secure"),
    ("/+CSCOE+/logon.html", r"(?i)/\+CSCOE\+/", "cisco", "adaptive_security_appliance_software", "Cisco ASA"),
    ("/ui/", r"(?i)<title>[^<]{0,20}vSphere", "vmware", "vcenter_server", "VMware vCenter"),
    ("/human.aspx", r"(?i)MOVEit (?:Transfer|DMZ)", "progress", "moveit_transfer", "MOVEit Transfer"),
    ("/WebInterface/login.html", r"(?i)CrushFTP", "crushftp", "crushftp", "CrushFTP"),
    ("/app", r"(?i)<title>[^<]{0,20}PaperCut (?:MF|NG|Login)", "papercut", "papercut_mf", "PaperCut"),
    ("/mifs/user/login.jsp", r"(?i)/mifs/[\s\S]{0,20000}?(?:MobileIron|Ivanti)", "ivanti", "endpoint_manager_mobile", "Ivanti Endpoint Manager Mobile"),
    ("/webui/", r"(?i)<title>\s*Cisco (?:IOS|Systems)[^<]{0,40}|webui-centerpanel", "cisco", "ios_xe", "Cisco IOS XE"),
]
HIDDEN = " (version not shown)"
# how nmap words the greeting of a service that is not a website (used on the "port" lines of the asset list)
SERVICES = [
    (r"RocketMQ broker " + N, "apache", "rocketmq", "Apache RocketMQ"),
    (r"ActiveMQ OpenWire transport " + N, "apache", "activemq", "Apache ActiveMQ"),
    (r"Samba (?:smbd )?" + N, "samba", "samba", "Samba"),
    (r"Exim smtpd " + N, "exim", "exim", "Exim"),
    (r"ProFTPD " + N, "proftpd", "proftpd", "ProFTPD"),
    (r"Redis key-value store " + N, "redis", "redis", "Redis"),
    (r"MongoDB " + N, "mongodb", "mongodb", "MongoDB"),
    (r"Apache httpd " + N, "apache", "http_server", "Apache HTTP Server"),
    (r"MiniServ " + N, "webmin", "webmin", "Webmin"),
    (r"Elasticsearch REST API " + N, "elastic", "elasticsearch", "Elasticsearch"),
    (r"CouchDB httpd " + N, "apache", "couchdb", "Apache CouchDB"),
]
# CISA/NVD file some products under more than one name; the version is compared under each of them
ALSO = {"nexus": ("nexus_repository_manager",), "jira_server": ("jira_data_center",), "liferay_portal": ("digital_experience_platform",)}
PATTERNS = [(re.escape(name) + r" version " + N, vendor, p, name) for _, _, vendor, product, name in RULES for p in (product, *ALSO.get(product, ()))]


def erlang_ssh(texts: list[str], asset: str) -> list:
    """Erlang's SSH service greets with the number of its ssh part, not with the OTP number the list uses. Repaired ssh parts per series: 4.15.3.12 (OTP 25.3.2.20), 5.1.4.8 (26.2.5.11), 5.2.10 (27.3.3)."""
    from . import kev
    from .models import Finding, Verification
    m = next((m for t in texts for m in [re.search(r"SSH-2\.0-Erlang/(\d+(?:\.\d+)+)", t)] if m), None)
    if not m:
        return []
    v = m.group(1)
    fixed = "5.2.10" if kev.vcmp(v, "5.2") >= 0 else "5.1.4.8" if kev.vcmp(v, "5") >= 0 else "4.15.3.12"
    if kev.vcmp(v, fixed) >= 0:
        return []
    c = "CVE-2025-32433"
    return [Finding(title=f"Erlang/OTP SSH {v} lets anyone run commands without signing in ({c})", category="known-vulnerability", severity="critical", asset=asset, url=asset, source="aegis-intel", rule_id="kev-version:erlang-ssh", cve=[c], kev=True,
                    confidence="medium", verification=Verification.LIKELY.value, cwe=["CWE-306"], evidence=f"The service greets with SSH-2.0-Erlang/{v}; the repaired number in this series is {fixed}.",
                    impact="Attackers use this flaw right now to take over devices.", remediation=kev.advice(c))]


async def look(get, base: str) -> list[str]:
    """-> ['Elasticsearch version 1.4.2', ...]. `get` is the scope-checked request function."""
    out, pages = [], {}

    async def page(path):
        if path not in pages:
            r = await get(base + path)
            pages[path] = "" if r is None else "\n".join(f"{k}: {v}" for k, v in r.headers.items()) + "\n\n" + r.text[:300_000]
            if r is not None and r.status_code == 200 and path not in ("/", "/aegis-no-such-page"):
                pages[path] = r.text[:300_000]
        return pages[path]
    for path, rx, _, _, name in RULES:
        m = re.search(rx, await page(path), re.M)
        if m and f"{name} version {m.group(1)}" not in out:
            out.append(f"{name} version {m.group(1)}")
    catch_all = await page("/aegis-no-such-page")
    for path, rx, _, _, name in NAMED:
        if any(o.startswith(name) for o in out) or (path != "/" and re.search(rx, catch_all)):      # a site that shows the same page everywhere proves nothing about this address
            continue
        if re.search(rx, await page(path)):
            out.append(name + HIDDEN)
    return out
