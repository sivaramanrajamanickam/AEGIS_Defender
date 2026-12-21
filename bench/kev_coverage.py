"""How many of the CISA 'Known Exploited Vulnerabilities' can AEGIS look for from the OUTSIDE?

The honest answer is never 100%: many KEV entries are bugs in desktop software, operating-system parts, drivers or appliances that cannot be tested over HTTP.
Classes used here:
  remote-template  a community nuclei template exists for the CVE -> AEGIS runs it (nuclei is part of every assessment)
  version-match    AEGIS can match it from a detected product/version (intel.kev_stack_findings) or the PC audit (software-to-CVE): needs a version, gives 'likely'
  not-remote       no remote test known: needs the host audit / patch inventory
Usage: python -m bench.kev_coverage <path to nuclei-templates> -> writes data/kev_coverage.json and docs/KEV_COVERAGE.md"""
from __future__ import annotations

import collections
import datetime as dt
import json
import os
import re
import sys


def template_cves(root: str) -> dict[str, str]:
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            m = re.match(r"(?i)(CVE-\d{4}-\d{4,7})\.ya?ml$", f)
            if m:
                out.setdefault(m.group(1).upper(), os.path.relpath(os.path.join(d, f), root))
    return out


def main(templates: str) -> int:
    kev = json.load(open("data/kev_snapshot.json"))["vulnerabilities"]
    tpl = template_cves(templates)
    rows, by_vendor = [], collections.defaultdict(lambda: [0, 0])
    for k in kev:
        cve = k["cveID"].upper()
        cls = "remote-template" if cve in tpl else "not-remote"
        rows.append({"cve": cve, "vendor": k.get("vendorProject", ""), "product": k.get("product", ""), "class": cls, "template": tpl.get(cve, ""),
                     "ransomware": k.get("knownRansomwareCampaignUse", ""), "added": k.get("dateAdded", "")})
        v = by_vendor[k.get("vendorProject", "?")]
        v[0] += 1
        v[1] += cls == "remote-template"
    cov = sum(1 for r in rows if r["class"] == "remote-template")
    os.makedirs("data", exist_ok=True)
    json.dump({"generated": dt.datetime.now(dt.timezone.utc).isoformat(), "kev_total": len(rows), "with_remote_template": cov, "nuclei_cve_templates": len(tpl), "rows": rows}, open("data/kev_coverage.json", "w"))
    md = [f"# KEV coverage (auto-generated {dt.date.today().isoformat()})", "",
          f"CISA lists **{len(rows)}** known exploited vulnerabilities. AEGIS has a ready remote test (community nuclei template, run in every assessment) for **{cov}** of them "
          f"(**{cov * 100 // max(1, len(rows))}%**). The rest need a detected product/version match, the PC/host audit, or cannot be tested from outside at all. "
          "This page never claims a site is free of KEV flaws.", "",
          "## Biggest gaps by vendor (entries without a remote test)", "", "| Vendor | KEV entries | with remote test |", "|---|---|---|"]
    for v, (n, c) in sorted(by_vendor.items(), key=lambda x: -(x[1][0] - x[1][1]))[:25]:
        md.append(f"| {v} | {n} | {c} |")
    ransom = [r for r in rows if r["class"] == "not-remote" and r["ransomware"] == "Known"]
    md += ["", f"## Used by ransomware but no remote test ({len(ransom)})", "", "Check these through the host audit / patch inventory:", ""]
    md += [f"- {r['cve']} - {r['vendor']} {r['product']}" for r in ransom[:60]]
    open("docs/KEV_COVERAGE.md", "w").write("\n".join(md) + "\n")
    print(f"KEV total {len(rows)}; remote template available for {cov}; nuclei CVE templates seen {len(tpl)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
