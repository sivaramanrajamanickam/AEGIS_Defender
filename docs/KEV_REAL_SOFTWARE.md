# CISA entries tested on real vulnerable software

**82 of 96 programs recognised** (58 by a real test, 27 by the version they show; three by both), 1 named for a person to check because it hides its version, 12 missed, 1 did not start. A healthy web server stayed silent.

Commit `de33be7`, run [51777731407.1](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51777731407), programs from vulhub `654512f`, public tests `53e4a92`, checklist `5e8423c9cc36`.

These are the only entries of the list with a public container in vulhub. The other 1,771 entries were checked on the simulated server only (`docs/KEV_ONE_BY_ONE.md`); most are Windows, phones, routers, firewalls and paid software.

- **test**: the running program gave the tell-tale answer. **version**: AEGIS read the program's version and it is on the affected list.
- AEGIS was given the start address that the program's own notes name, as an operator would.
- Many programs run on their first-start page. Cacti and Craft CMS, for example, are not installed there, so their flaw cannot be reached.
- The polkit flaw works only from inside a computer. The computer audit is made for that, not a network scan.
- After this run one fault was fixed: a site whose start page answers with an error was not looked at. In the re-run ([51781366331](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/51781366331), commit `a896d0c`) CVE-2024-56145 and CVE-2025-32432 (both Craft CMS) moved from missed to "needs a person"; the two GitLab, the Airflow and the Cacti entries were missed again, and ActiveMQ again did not start there. The headline above is not changed by it.

| Entry | Flaw | Result | How | What to do |
|---|---|---|---|---|
| CVE-2010-2861 | Adobe ColdFusion Directory Traversal Vulnerability | found | test | update to any version newer than 9.0.1 |
| CVE-2012-1823 | PHP-CGI Query String Parameter Vulnerability | found | test | update to 5.3.12 or newer |
| CVE-2014-0160 | OpenSSL Information Disclosure Vulnerability | found | test | update to 1.0.1g or newer |
| CVE-2014-3120 | Elasticsearch Remote Code Execution Vulnerability | found | test | update to 1.2.0 or newer |
| CVE-2014-6271 | GNU Bourne-Again Shell (Bash) Arbitrary Code Execution Vulnerability | found | test | update to any version newer than 4.3 |
| CVE-2015-1427 | Elasticsearch Groovy Scripting Engine Remote Code Execution Vulnerability | found | test + version | update to 1.3.8 or newer |
| CVE-2016-3088 | Apache ActiveMQ Improper Input Validation Vulnerability | found | test | update to 5.14.0 or newer |
| CVE-2016-3714 | ImageMagick Improper Input Validation Vulnerability | missed | no ready-made test exists | update to any version newer than 6.9.3-9 |
| CVE-2016-4437 | Apache Shiro Code Execution Vulnerability | found | test | update to 0.18.1 or newer |
| CVE-2017-1000353 | Jenkins Remote Code Execution Vulnerability | found | version | update to any version newer than 2.56 |
| CVE-2017-10271 | Oracle Corporation WebLogic Server Remote Code Execution Vulnerability | found | test | update to a version newer than 12.2.1.2.0 |
| CVE-2017-12149 | Red Hat JBoss Application Server Remote Code Execution Vulnerability | found | test | update to a version newer than 5.2.2 |
| CVE-2017-12615 | Apache Tomcat on Windows Remote Code Execution Vulnerability | found | test | update to any version newer than 7.0.79 |
| CVE-2017-17562 | Embedthis GoAhead Remote Code Execution Vulnerability | missed |  | update to 3.6.5 or newer |
| CVE-2017-3066 | Adobe ColdFusion Deserialization Vulnerability | needs person | no ready-made test exists | update to a version newer than 2016 |
| CVE-2017-7494 | Samba Remote Code Execution Vulnerability | found | version | update to 4.4.0 or newer |
| CVE-2017-9841 | PHPUnit Command Injection Vulnerability | found | test | update to 5.6.3 or newer |
| CVE-2018-1000861 | Jenkins Stapler Web Framework Deserialization of Untrusted Data Vulnerability | found | test | update to any version newer than 2.138.3 |
| CVE-2018-1273 | VMware Tanzu Spring Data Commons Property Binder Vulnerability | found | test | update to any version newer than 1.12.10 |
| CVE-2018-2628 | Oracle WebLogic Server Unspecified Vulnerability | found | test | update to a version newer than 12.2.1.3 |
| CVE-2018-7600 | Drupal core Remote Code Execution Vulnerability | found | version | update to 8.3.9 or newer |
| CVE-2018-7602 | Drupal Core Remote Code Execution Vulnerability | found | version | update to 7.59 or newer |
| CVE-2019-0193 | Apache Solr DataImportHandler Code Injection Vulnerability | found | version | update to 7.7.3 or newer |
| CVE-2019-10758 | MongoDB mongo-express Remote Code Execution Vulnerability | found | test | update to 0.54.0 or newer |
| CVE-2019-11043 | PHP FastCGI Process Manager (FPM) Buffer Overflow Vulnerability | found | test | update to 7.1.33 or newer |
| CVE-2019-11581 | Atlassian Jira Server and Data Center Server-Side Template Injection Vulnerability | found | version | update to 7.6.14 or newer |
| CVE-2019-15107 | Webmin Command Injection Vulnerability | found | version | update to any version newer than 1.920 |
| CVE-2019-17558 | Apache Solr VelocityResponseWriter Plug-In Remote Code Execution Vulnerability | found | test | update to 7.7.3 or newer |
| CVE-2019-3396 | Atlassian Confluence Server and Data Center Server-Side Template Injection Vulnerability | found | version | update to 6.6.12 or newer |
| CVE-2019-5418 | Rails Ruby on Rails Path Traversal Vulnerability | found | test | update to 4.2.11.1 or newer |
| CVE-2019-7238 | Sonatype Nexus Repository Manager Incorrect Access Control Vulnerability | found | version | update to 3.15.0 or newer |
| CVE-2019-7609 | Kibana Arbitrary Code Execution | found | version | update to 5.6.15 or newer |
| CVE-2020-10199 | Sonatype Nexus Repository Remote Code Execution Vulnerability | found | version | update to 3.21.2 or newer |
| CVE-2020-11651 | SaltStack Salt Authentication Bypass Vulnerability | missed | no ready-made test exists | update to 2019.2.4 or newer |
| CVE-2020-11652 | SaltStack Salt Path Traversal Vulnerability | found | test | update to 2019.2.4 or newer |
| CVE-2020-11978 | Apache Airflow Command Injection | missed |  | update to 1.10.11 or newer |
| CVE-2020-14882 | Oracle WebLogic Server Remote Code Execution Vulnerability | found | test + version | update to a version newer than 14.1.1.0.0 |
| CVE-2020-16846 | SaltStack Salt Shell Injection Vulnerability | found | test | update to 2015.8.10 or newer |
| CVE-2020-17519 | Apache Flink Improper Access Control Vulnerability | found | test | update to 1.11.3 or newer |
| CVE-2020-1938 | Apache Tomcat Improper Privilege Management Vulnerability | found | version | update to a version newer than 1.12.0 |
| CVE-2020-7247 | OpenSMTPD Remote Code Execution Vulnerability | found | test | update to a version newer than 6.6 |
| CVE-2020-7961 | Liferay Portal Deserialization of Untrusted Data Vulnerability | found | version | update to 7.2.1 or newer |
| CVE-2021-21311 | Adminer Server-Side Request Forgery Vulnerability | found | version | update to 4.7.9 or newer |
| CVE-2021-22205 | GitLab Community and Enterprise Editions Remote Code Execution Vulnerability | found | test | update to 13.8.8 or newer |
| CVE-2021-26084 | Atlassian Confluence Server and Data Center Object-Graph Navigation Language (OGNL) Injection Vulnerability | found | version | update to 6.13.23 or newer |
| CVE-2021-3129 | Laravel Ignition File Upload Vulnerability | found | test | update to 2.5.2 or newer |
| CVE-2021-4034 | Red Hat Polkit Out-of-Bounds Read and Write Vulnerability | missed | no ready-made test exists | update to 121 or newer |
| CVE-2021-40438 | Apache HTTP Server-Side Request Forgery (SSRF) | found | test | update to a version newer than 8.0 |
| CVE-2021-41277 | Metabase GeoJSON API Local File Inclusion Vulnerability | found | test | update to a version newer than 1.40.4 |
| CVE-2021-41773 | Apache HTTP Server Path Traversal Vulnerability | found | test | update to a version newer than 2.4.49 |
| CVE-2021-42013 | Apache HTTP Server Path Traversal Vulnerability | found | test | update to a version newer than 2.4.50 |
| CVE-2021-43798 | Grafana Path Traversal Vulnerability | found | test | update to 8.0.7 or newer |
| CVE-2021-44228 | Apache Log4j2 Remote Code Execution Vulnerability | found | test | update to 2.7.0 or newer |
| CVE-2022-0543 | Debian-specific Redis Server Lua Sandbox Escape Vulnerability | found | test | no fixed version is published in the public data |
| CVE-2022-22947 | VMware Spring Cloud Gateway Code Injection Vulnerability | found | test | update to 3.0.7 or newer |
| CVE-2022-22963 | VMware Tanzu Spring Cloud Function Remote Code Execution Vulnerability | found | test | update to any version newer than 3.1.6 |
| CVE-2022-22965 | Spring Framework JDK 9+ Remote Code Execution Vulnerability | found | test | update to 5.2.20 or newer |
| CVE-2022-24706 | Apache CouchDB Insecure Default Initialization of Resource Vulnerability | found | test | update to 3.2.2 or newer |
| CVE-2022-24816 | OSGeo GeoServer JAI-EXT Code Injection Vulnerability | missed | no ready-made test exists | update to 1.1.22 or newer |
| CVE-2022-26134 | Atlassian Confluence Server and Data Center Remote Code Execution Vulnerability | found | version | update to 7.4.17 or newer |
| CVE-2022-46169 | Cacti Command Injection Vulnerability | missed |  | update to 1.2.23 or newer |
| CVE-2023-21839 | Oracle WebLogic Server Unspecified Vulnerability | found | test | update to a version newer than 14.1.1.0.0 |
| CVE-2023-22515 | Atlassian Confluence Data Center and Server Broken Access Control Vulnerability | found | version | update to 8.3.3 or newer |
| CVE-2023-22527 | Atlassian Confluence Data Center and Server Template Injection Vulnerability | found | version | update to 8.5.4 or newer |
| CVE-2023-23752 | Joomla! Improper Access Control Vulnerability | found | test | update to 4.2.8 or newer |
| CVE-2023-26360 | Adobe ColdFusion Deserialization of Untrusted Data Vulnerability | found | test | update to a version newer than 2021 |
| CVE-2023-27524 | Apache Superset Insecure Default Initialization of Resource Vulnerability | found | test | update to any version newer than 2.0.1 |
| CVE-2023-28432 | MinIO Information Disclosure Vulnerability | found | test | update to 2023-03-20t20-16-18z or newer |
| CVE-2023-29300 | Adobe ColdFusion Deserialization of Untrusted Data Vulnerability | found | test | update to a version newer than 2023 |
| CVE-2023-32315 | Ignite Realtime Openfire Path Traversal Vulnerability | found | test | update to 4.6.8 or newer |
| CVE-2023-33246 | Apache RocketMQ Command Execution Vulnerability | found | test | update to 4.9.6 or newer |
| CVE-2023-42793 | JetBrains TeamCity Authentication Bypass Vulnerability | found | test | update to 2023.05.4 or newer |
| CVE-2023-46604 | Apache ActiveMQ Deserialization of Untrusted Data Vulnerability | not tested | the program never answered |  |
| CVE-2023-49103 | ownCloud graphapi Information Disclosure Vulnerability | found | test | update to a version newer than 0.3.0 |
| CVE-2024-23897 | Jenkins Command Line Interface (CLI) Path Traversal Vulnerability | found | test | update to 2.426.3 or newer |
| CVE-2024-27198 | JetBrains TeamCity Authentication Bypass Vulnerability | found | test | update to 2023.11.4 or newer |
| CVE-2024-27348 | Apache HugeGraph-Server Improper Access Control Vulnerability | found | version | update to 1.3.0 or newer |
| CVE-2024-36401 | OSGeo GeoServer GeoTools Eval Injection Vulnerability | found | test | update to 2.22.6 or newer |
| CVE-2024-38856 | Apache OFBiz Incorrect Authorization Vulnerability | found | test | update to 18.12.15 or newer |
| CVE-2024-45195 | Apache OFBiz Forced Browsing Vulnerability | found | version | update to 18.12.16 or newer |
| CVE-2024-56145 | Craft CMS Code Injection Vulnerability | missed |  | update to 3.9.14 or newer |
| CVE-2025-24813 | Apache Tomcat Path Equivalence Vulnerability | found | version | update to 9.0.99 or newer |
| CVE-2025-29927 | Vercel Next.js Improper Authorization Vulnerability | found | test | update to 12.3.5 or newer |
| CVE-2025-32432 | Craft CMS Code Injection Vulnerability | missed |  | update to 3.9.15 or newer |
| CVE-2025-32433 | Erlang Erlang/OTP SSH Server Missing Authentication for Critical Function Vulnerability | found | version | update to 25.3.2.20 or newer |
| CVE-2025-3248 | Langflow Missing Authentication Vulnerability | found | test | update to 1.3.0 or newer |
| CVE-2025-54068 | Laravel Livewire Code Injection Vulnerability | found | test | update to 3.6.4 or newer |
| CVE-2025-55182 | Meta React Server Components Remote Code Execution Vulnerability | found | test | update to a version newer than 19.2.0 |
| CVE-2025-68613 | n8n Improper Control of Dynamically-Managed Code Resources Vulnerability | found | version | update to 1.120.4 or newer |
| CVE-2026-24061 | GNU InetUtils Argument Injection Vulnerability | missed |  | update to any version newer than 2.7 |
| CVE-2026-33017 | Langflow Code Injection Vulnerability | found | test | update to 1.8.2 or newer |
| CVE-2026-34197 | Apache ActiveMQ Improper Input Validation Vulnerability | found | test + version | update to 6.2.3 or newer |
| CVE-2026-34486 | Apache Tomcat Missing Encryption of Sensitive Data Vulnerability | found | version | update to a version newer than 11.0.20 |
| CVE-2026-63030 | WordPress Core Interpretation Conflict Vulnerability | found | test | update to 6.9.5 or newer |
| CVE-2026-85706 | GitLab Community Edition and Enterprise Edition Path Traversal Vulnerability | missed |  | update to 18.11.12 or newer |
| CVE-2026-97229 | GitLab Community Edition and Enterprise Edition Integer Overflow or Wraparound Vulnerability | missed |  | update to 19.2.8 or newer |
