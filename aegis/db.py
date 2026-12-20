"""Persistence. PostgreSQL in production (AEGIS_DB), SQLite for local/dev/tests."""
from __future__ import annotations

import json
import os
import time

from sqlalchemy import (Boolean, Column, Float, ForeignKey, Integer, String, Text,
                        create_engine, select)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .models import Finding, new_id


def db_url() -> str:
    return os.environ.get("AEGIS_DB", "sqlite:///aegis.db")


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"
    id = Column(String, primary_key=True, default=new_id)
    name = Column(String, nullable=False)
    created = Column(Float, default=time.time)


class Target(Base):
    __tablename__ = "targets"
    id = Column(String, primary_key=True, default=new_id)
    project_id = Column(String, ForeignKey("projects.id"))
    url = Column(String, nullable=False)
    scope_json = Column(Text, nullable=False)        # Scope rules
    auth_json = Column(Text, nullable=False)         # Authorisation record
    created = Column(Float, default=time.time)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(String, primary_key=True, default=new_id)
    target_id = Column(String, ForeignKey("targets.id"))
    profile = Column(String)
    status = Column(String, default="queued")        # queued/running/done/failed/interrupted
    started = Column(Float, default=time.time)
    finished = Column(Float, nullable=True)
    coverage_json = Column(Text, default="{}")
    params_json = Column(Text, default="{}")        # repo path, tool selection etc. (needed to resume)
    summary_json = Column(Text, default="{}")       # attack paths, risk summary


class ToolExecution(Base):
    __tablename__ = "tool_executions"
    id = Column(String, primary_key=True, default=new_id)
    scan_id = Column(String, ForeignKey("scans.id"))
    tool = Column(String)
    status = Column(String)                          # ok/failed/skipped/unavailable/timeout/done
    detail = Column(Text, default="")
    version = Column(String, default="")
    started = Column(Float, default=time.time)
    duration = Column(Float, default=0.0)
    findings = Column(Integer, default=0)
    raw_output = Column(Text, default="")            # raw scanner evidence preserved
    findings_json = Column(Text, default="[]")       # parsed findings (so resume keeps them)


class FindingRow(Base):
    __tablename__ = "findings"
    pk = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String, ForeignKey("scans.id"), index=True)
    fid = Column(String, index=True)
    category = Column(String)
    severity = Column(String)
    verification = Column(String)
    confidence = Column(String)
    asset = Column(String)
    url = Column(Text)
    source = Column(String)
    data = Column(Text)                              # full Finding as JSON


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(Float, default=time.time)
    scan_id = Column(String, nullable=True)
    kind = Column(String)
    message = Column(Text)


class Remediation(Base):
    """Per-client fix tracking; keyed by target+finding id so it survives re-scans."""
    __tablename__ = "remediation"
    pk = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(String, ForeignKey("targets.id"), index=True)
    fid = Column(String, index=True)
    status = Column(String, default="open")     # open | in_progress | fixed | accepted_risk
    note = Column(Text, default="")
    updated = Column(Float, default=time.time)


class Store:
    def __init__(self, url: str | None = None):
        url = url or db_url()
        kw = {}
        if url.startswith("sqlite"):
            from sqlalchemy.pool import StaticPool
            kw["connect_args"] = {"check_same_thread": False}
            if ":memory:" in url:
                kw["poolclass"] = StaticPool
        self.engine = create_engine(url, future=True, **kw)
        Base.metadata.create_all(self.engine)
        self.S = sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self.S()

    def audit(self, kind: str, message: str, scan_id: str | None = None):
        with self.session() as s:
            s.add(AuditEvent(kind=kind, message=message, scan_id=scan_id))
            s.commit()

    def add_findings(self, scan_id: str, findings: list[Finding]):
        with self.session() as s:
            for f in findings:
                s.add(FindingRow(scan_id=scan_id, fid=f.id, category=f.category, severity=f.severity,
                                 verification=f.verification, confidence=f.confidence, asset=f.asset,
                                 url=f.url, source=f.source, data=json.dumps(f.to_dict())))
            s.commit()

    def findings(self, scan_id: str) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(FindingRow).where(FindingRow.scan_id == scan_id)).scalars()
            return [json.loads(r.data) for r in rows]

    def clear_findings(self, scan_id: str):
        with self.session() as s:
            s.query(FindingRow).filter(FindingRow.scan_id == scan_id).delete()
            s.commit()


    def get_scan(self, scan_id: str):
        with self.session() as s:
            return s.get(Scan, scan_id)

    def get_target(self, target_id: str):
        with self.session() as s:
            return s.get(Target, target_id)

    def tool_execs(self, scan_id: str) -> list[ToolExecution]:
        with self.session() as s:
            return list(s.execute(select(ToolExecution).where(ToolExecution.scan_id == scan_id)).scalars())

    def list_scans(self, target_id: str | None = None):
        with self.session() as s:
            q = select(Scan).order_by(Scan.started.desc())
            if target_id:
                q = q.where(Scan.target_id == target_id)
            return list(s.execute(q).scalars())

    def remediation(self, target_id: str) -> dict:
        with self.session() as s:
            return {r.fid: {"status": r.status, "note": r.note} for r in
                    s.execute(select(Remediation).where(Remediation.target_id == target_id)).scalars()}

    def set_remediation(self, target_id: str, fid: str, status: str, note: str = ""):
        if status not in ("open", "in_progress", "fixed", "accepted_risk"):
            raise ValueError("bad status")
        with self.session() as s:
            r = s.execute(select(Remediation).where(Remediation.target_id == target_id, Remediation.fid == fid)).scalar_one_or_none()
            if r is None:
                r = Remediation(target_id=target_id, fid=fid)
                s.add(r)
            r.status, r.note, r.updated = status, note[:2000], time.time()
            s.commit()
        self.audit("remediation", f"{fid} -> {status}")
