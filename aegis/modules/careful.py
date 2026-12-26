"""One gate for every request to an ordinary (not disposable) site.

Scripts of a site name addresses such as /api/school/removeStaff or /api/prefect/resetMarks. A well-made site acts on them only when a signed-in person sends data, but a badly made one may
already act on a plain visit, so AEGIS does not call them at all. Only a target that the operator approved for writing tests may be called there. Each request is also counted with its answer,
so that a report can always show what was asked."""
from __future__ import annotations

import re
from collections import Counter
from contextvars import ContextVar

import httpx

API = re.compile(r"(?i)/(api|rest|ajax|rpc|services?|v\d+)/")
# doing words at the start of a path part: removeStaff, remove-staff, remove_staff, and the clear ones also alone (/api/remove)
CHANGES = re.compile(r"/(?:(?:add|edit|update|save|remove|delete|destroy|reset|change|create|insert|upload|import|clear|drop|purge|wipe|revoke|disable|enable|approve|reject|cancel|restart|shutdown)(?=[A-Z_\-/.]|$)"
                     r"|(?:set|new|manage|send|mark|report|return|borrow|submit|assign|move|register|activate|deactivate|unlock|lock|pay|buy|transfer)(?=[A-Z_\-]))")


class Refused(httpx.RequestError):
    """Not sent: the address changes data by its name."""


def changes_data(path: str) -> bool:
    return bool(API.search(path + "/") and CHANGES.search(path))


class Gate:
    def __init__(self, writes_allowed: bool = False):
        self.writes_allowed = writes_allowed
        self.refused: set[str] = set()
        self.log: Counter = Counter()

    async def before(self, request: httpx.Request) -> None:
        if not self.writes_allowed and changes_data(request.url.path):
            self.refused.add(request.url.path)
            raise Refused(f"not sent: {request.url.path} changes data by its name", request=request)

    async def after(self, response: httpx.Response) -> None:
        self.log[(response.request.method, response.request.url.path[:200], response.status_code)] += 1

    def hooks(self) -> dict:
        return {"request": [self.before], "response": [self.after]}

    def rows(self, most: int = 4000) -> list[str]:
        return [f"{m} {p} -> {s}" + (f" ({n}x)" if n > 1 else "") for (m, p, s), n in sorted(self.log.items())][:most]


GATE: ContextVar[Gate | None] = ContextVar("aegis_gate", default=None)      # set for the length of one audit; every client made in it passes this gate


def hooks() -> dict:
    g = GATE.get()
    return g.hooks() if g else {}
