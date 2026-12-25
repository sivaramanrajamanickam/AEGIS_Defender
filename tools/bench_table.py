"""Score table for docs/BENCHMARKS.md, written from the stored results (bench/baseline/*.json) so that no number is typed by hand."""
import json
from pathlib import Path

ORDER = [("lab", "AEGIS sample lab (weak copy)"), ("juice", "OWASP Juice Shop"), ("crapi", "OWASP crAPI"), ("dvwa", "DVWA"), ("vampi", "VAmPI"), ("dvga", "DVGA"), ("webgoat", "WebGoat"), ("nodegoat", "NodeGoat"),
         ("wrongsecrets", "WrongSecrets"), ("faultline", "FaultLine, catalogue list (old rules)"), ("faultline-routes", "FaultLine, full address list"), ("nua1", "Nua lab 1"), ("nua2", "Nua lab 2"), ("nua3", "Nua lab 3"),
         ("nua4", "Nua lab 4"), ("nua5", "Nua lab 5"), *((f"nua{i}-src", f"Nua lab {i}, with source code") for i in range(1, 6)), ("api-challenges", "OWASP API Vulnerabilities Challenges")]


def version(key: str, recorded: str) -> str:
    """A target of several containers: name the one that is the target, not its database."""
    parts = [x.strip() for x in recorded.split(",")]
    return next((x for x in parts if key.split("-")[0] in x.lower()), parts[0])[:60]


def main():
    print("| Target | Found | Needs a person | Missed | Not tested | Commit | Run | Target version | Checklist |\n|---|---|---|---|---|---|---|---|---|")
    for key, name in ORDER:
        if not (Path("bench/baseline") / f"{key}.json").exists():
            continue                                                       # no stored run yet: no row, never a guessed number
        d = json.loads((Path("bench/baseline") / f"{key}.json").read_text(encoding="utf-8"))
        st, p = list((d.get("states") or {k: "found" if v else "missed" for k, v in d["found"].items()}).values()), d["provenance"]
        n = {s: st.count(s) for s in ("found", "manual_required", "missed", "not_tested")}
        total = len(st)
        print(f"| {name} | **{n['found']} of {total}** | {n['manual_required']} | {n['missed']} | {n['not_tested']} | `{p['aegis_commit'][:7]}` | [{p['run_id']}.{p['run_attempt']}](https://github.com/sivaramanrajamanickam/AEGIS_Defender/actions/runs/{p['run_id']}) "
              f"| {version(key, p['target_version'])} | `{p['checklist_version']}` |")


if __name__ == "__main__":
    main()
