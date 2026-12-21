"""Who may do what: the expected-access table that gives IDOR/BOLA testing a ground truth.

Identities = the test accounts (by label) + the anonymous visitor. Each seeded test resource has an owner. A rule decides what each identity
SHOULD be allowed to do; AEGIS then compares with what the server actually did. A mismatch against a stated expectation is `confirmed`
(evidence), whereas a guess without ground truth stays `needs_manual` (see access.py)."""
from __future__ import annotations

from dataclasses import dataclass, field

ANON = "anonymous"


@dataclass
class Resource:
    name: str
    owner: str                         # identity label that owns it
    read: dict | None = None           # request dict: {"method","url","json"?}
    write: dict | None = None          # request dict + "field" (the JSON field AEGIS changes) ; restored afterwards
    delete: dict | None = None
    public: bool = False               # True = anybody may read it (e.g. a public notice)


@dataclass
class Matrix:
    identities: list[str]
    resources: list[Resource]
    privileged: set = field(default_factory=set)       # identities allowed to access everything (e.g. an admin)

    def may_read(self, who: str, r: Resource) -> bool:
        return r.public or who == r.owner or who in self.privileged

    def may_write(self, who: str, r: Resource) -> bool:
        return who == r.owner or who in self.privileged


def _req(x) -> dict | None:
    if not x:
        return None
    if isinstance(x, str):
        return {"method": "GET", "url": x}
    if not isinstance(x, dict) or "url" not in x:
        raise ValueError("a request needs a 'url'")
    return {"method": str(x.get("method", "GET")).upper(), **{k: v for k, v in x.items() if k != "method"}}


def parse(manifest: dict, known_labels: list[str]) -> Matrix:
    """Validate the manifest. Raises ValueError with a plain-language reason."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    ids = [str(i) for i in manifest.get("identities", [])]
    if len(ids) < 2:
        raise ValueError("manifest needs at least two identities (two test accounts) to compare")
    missing = [i for i in ids if i not in known_labels]
    if missing:
        raise ValueError(f"identities not among the supplied accounts: {', '.join(missing)}")
    res = []
    for r in manifest.get("resources", []):
        if r.get("owner") not in ids:
            raise ValueError(f"resource {r.get('name')!r}: owner must be one of the identities")
        res.append(Resource(str(r.get("name") or r.get("owner")), r["owner"], _req(r.get("read")), _req(r.get("write")), _req(r.get("delete")), bool(r.get("public"))))
    if not res and not manifest.get("profile") and not manifest.get("ssrf") and not manifest.get("enumeration") and not manifest.get("registration"):
        raise ValueError("manifest lists nothing to test (resources / profile / ssrf / enumeration)")
    return Matrix(ids, res, set(manifest.get("privileged", [])))
