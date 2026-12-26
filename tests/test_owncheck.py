"""The owner's four checks: source code, log files, suspicious files, changed files. All samples are harmless and made here."""
import io
import json
import time
import zipfile

import pytest

from aegis import filecheck, logcheck, owncheck, unlocked, watchfiles

DB = 'export const db = {};\n'
AUTH = '''import jwt from "jsonwebtoken";
export function withAdmin(handler) { return async (req, res) => { const me = jwt.verify(req.cookies.session, process.env.K); if (!me) return res.status(401).end();
  if (me.role !== "Admin") return res.status(403).end(); return handler(req, res); }; }
export async function getMe(req) { try { return jwt.verify(req.cookies.session, process.env.K); } catch { return null; } }
'''
EDIT = '''import { db } from "../../../lib/db";
// const me = await getMe(req); if (!me) return res.status(401).end();
export default async function handler(req, res) {
  const { identifier, name, role } = req.body;
  await db.query("UPDATE users SET name=?, role=? WHERE username=?", [name, role, identifier]);
  res.json({ success: true }); }
'''


def site(tmp_path, files):
    for name, text in files.items():
        f = tmp_path / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return {(r.path, r.method): r for r in unlocked.read(str(tmp_path))[0]}, unlocked.findings(unlocked.read(str(tmp_path))[0], "x")


def test_nextjs_open_guarded_and_commented_out(tmp_path):
    rs, fs = site(tmp_path, {"lib/db.js": DB, "lib/auth.js": AUTH, "pages/api/admin/editUser.js": EDIT,
                             "pages/api/admin/removeUsers.js": 'import { db } from "@/lib/db"; import { withAdmin } from "@/lib/auth";\nexport default withAdmin(async (req, res) => { await db.user.delete({ where: { id: req.body.id } }); });',
                             "pages/api/admin/updateSettings.js": 'import { db } from "@/lib/db"; import { getMe } from "@/lib/auth";\nexport default async function h(req, res) { const me = await getMe(req); if (!me) return res.status(401).end(); await db.settings.update({ data: req.body }); }',
                             "pages/api/news.js": 'export default function h(req, res) { res.json({ hello: 1 }); }'})
    state = {p.rsplit("/", 1)[1]: r.state for (p, _), r in rs.items()}
    assert state == {"editUser": "NO CHECK", "removeUsers": "login and role", "updateSettings": "login only", "news": "NO CHECK"}
    rules = {f.rule_id: f.severity for f in fs}
    assert rules["code:no-login:/api/admin/editUser"] == "critical" and "code:role-from-caller:/api/admin/editUser" in rules
    assert rules["code:no-role:/api/admin/updateSettings"] == "high" and "code:saves-everything:/api/admin/updateSettings" in rules
    assert not any("removeUsers" in r or "news" in r for r in rules)


def test_nextjs_middleware_counts_only_where_it_applies(tmp_path):
    route = 'import { db } from "@/lib/db";\nexport async function GET() { return Response.json(await db.student.findMany()); }'
    rs, fs = site(tmp_path, {"lib/db.js": DB, "middleware.ts": 'export function middleware(req) { if (!req.cookies.get("session")) return NextResponse.json({}, { status: 401 }); }\nexport const config = { matcher: ["/api/school/:path*"] };',
                             "app/api/school/students/route.ts": route, "app/api/open/students/route.ts": route})
    assert rs[("/api/school/students", "GET")].state == "login only" and rs[("/api/open/students", "GET")].state == "NO CHECK"
    assert {f.rule_id for f in fs} == {"code:middleware-only:/api/school/students", "code:no-login:/api/open/students"}


def test_unreadable_helper_is_unclear_not_safe(tmp_path):
    rs, fs = site(tmp_path, {"pages/api/orders.js": 'import { protect } from "some-auth-package";\nexport default protect(async (req, res) => { res.json(await db.order.findMany()); });'})
    assert rs[("/api/orders", "ANY")].state == "unclear" and fs[0].verification == "needs_manual"


def test_express_flask_and_php(tmp_path):
    rs, _ = site(tmp_path, {
        "server.js": 'const express = require("express"); const app = express(); const admin = require("./routes/admin"); const { requireAdmin } = require("./auth");\napp.get("/api/items", (req, res) => db.item.find());\napp.use("/admin", requireAdmin, admin);',
        "auth.js": 'exports.requireAdmin = function (req, res, next) { if (!req.session.user || req.session.user.role !== "admin") return res.status(403).end(); next(); };',
        "routes/admin.js": 'const router = require("express").Router();\nrouter.delete("/user/:id", (req, res) => User.deleteOne({ _id: req.params.id }));\nmodule.exports = router;',
        "app.py": 'from flask import Flask, session, abort\napp = Flask(__name__)\n@app.route("/doc/<int:doc_id>")\ndef doc(doc_id):\n    if not session.get("user"):\n        abort(401)\n    return DB.execute("SELECT * FROM docs WHERE id=?", (doc_id,)).fetchone()\n',
        "save.php": '<?php $n = $_POST["name"]; mysqli_query($c, "INSERT INTO users VALUES (?)");', "safe.php": '<?php session_start(); if (!isset($_SESSION["user"])) { header("Location: login.php"); exit; } mysqli_query($c, "DELETE FROM x WHERE a=" . $_POST["a"]);'})
    got = {p: r.state for (p, _), r in rs.items()}
    assert got == {"/api/items": "NO CHECK", "/admin/user/{id}": "login and role", "/doc/{doc_id}": "login only", "/save.php": "NO CHECK", "/safe.php": "login only"}
    assert any("decided by a number" in n for n in rs[("/doc/{doc_id}", "GET")].notes)


def test_nothing_recognised_is_not_clean(tmp_path):
    (tmp_path / "readme.js").write_text("console.log(1)")
    r = owncheck.run("code", [str(tmp_path)])
    assert not r["complete"] and "NOT a clean result" in r["summary"]


# ------------------------------------------------------------------ logs
def line(ip, t, m, p, s, n, ua="Mozilla/5.0"):
    return f'{ip} - - [{time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(1766000000 + t))}] "{m} {p} HTTP/1.1" {s} {n} "-" "{ua}"'


def quiet():
    return [line(f"10.0.0.{i % 90 + 1}", i * 60, "GET", ["/", "/about", f"/news/{i % 20}"][i % 3], 200, 3000 + i % 3 * 500) for i in range(900)] + [line(f"10.0.1.{i}", i * 600, "POST", "/api/auth", 401 if i % 4 == 0 else 200, 90) for i in range(1, 40)]


def rules(tmp_path, lines, name="a.log"):
    f = tmp_path / name
    f.write_text("\n".join(lines))
    fs, info = logcheck.analyse([str(f)])
    return {x.rule_id: x for x in fs}, info


def test_ordinary_log_is_silent(tmp_path):
    got, info = rules(tmp_path, quiet())
    assert got == {} and info["understood"] == info["lines"] == 939


def test_break_in_is_seen_and_secrets_stay_hidden(tmp_path):
    a = "203.0.113.9"
    got, _ = rules(tmp_path, quiet() + [line(a, 100 + i, "POST", "/api/auth", 401, 30) for i in range(30)] + [
        line(a, 200, "POST", "/api/auth", 200, 200), line(a, 210, "POST", "/api/admin/editUser", 200, 16, "python-requests/2.31"), line(a, 220, "GET", "/.env", 200, 512), line(a, 230, "GET", "/uploads/x.php?token=abc123", 200, 5)]
        + [line("198.51.100.4", 300, "GET", p, 200, 9000, "curl/8") for p in ("/api/school/getStudents", "/api/school/getStaff", "/api/admin/getUsers")] + [line("198.51.100.7", 400 + i, "GET", f"/orders/{i + 1000}", 200, 700) for i in range(80)])
    assert {"log:guessed-login", "log:guessing", "log:scripted-change", "log:secret-file", "log:back-door", "log:lists-fetched", "log:record-walk"} <= set(got)
    assert got["log:guessed-login"].severity == "critical" and "abc123" not in got["log:back-door"].evidence


def test_refused_attempts_and_single_page_sites_are_no_break_in(tmp_path):
    got, _ = rules(tmp_path, quiet() + [line("9.9.9.9", i, "GET", "/.env", 404, 100) for i in range(5)] + [line("9.9.9.9", i, "GET", "/x?id=1'+union+select+1", 403, 100) for i in range(5)])
    assert set(got) == {"log:attacks"} and got["log:attacks"].severity == "low"
    got, _ = rules(tmp_path, [line(f"10.0.0.{i % 9}", i, "GET", "/p", 200, 1111) for i in range(100)] + [line("9.9.9.9", 5, "GET", "/.env", 200, 1111)])          # the same page for every address
    assert "log:secret-file" not in got


def test_other_formats_and_unknown_ones(tmp_path):
    iis = ["#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-bytes cs(User-Agent)", "2026-12-20 10:00:00 1.2.3.4 GET /backup.sql - 200 900 Mozilla/5.0"]
    assert "log:secret-file" in rules(tmp_path, iis)[0]
    js = [json.dumps({"ts": 1766000000.5, "request": {"client_ip": "1.2.3.4", "method": "GET", "uri": "/.git/config", "headers": {"User-Agent": ["x"]}}, "status": 200, "size": 77})]
    assert "log:secret-file" in rules(tmp_path, js)[0]
    ssh = [f"Dec 20 10:00:{i:02} srv sshd[1]: Failed password for root from 5.6.7.8 port 1 ssh2" for i in range(20)] + ["Dec 20 10:01:00 srv sshd[1]: Accepted password for root from 5.6.7.8 port 1 ssh2"]
    assert "log:guessed-ssh" in rules(tmp_path, ssh)[0]
    (tmp_path / "b.log").write_text("this is something else\n" * 5)
    r = owncheck.run("log", [str(tmp_path / "b.log")])
    assert not r["complete"] and "NOT ASSESSED" in r["summary"]


# ------------------------------------------------------------------ files
def test_dangerous_and_honest_files():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as a:
        a.writestr("../../x.txt", "x")
    php = b"<?php ev" + b"al($_POST['a']); ?>"
    got = {n: filecheck.look(n, b) for n, b in {"holiday.jpg": b"\xff\xd8\xff\xe0" + php, "invoice.pdf.exe": b"MZ" + bytes(99), "bill.pdf": b"MZ" + bytes(99), "a.zip": z.getvalue(), "trick.pdf": b"%PDF-1.4 /OpenAction << /J#61vaScript (x) >>",
                                                "ok.pdf": b"%PDF-1.4 /Pages 2", "ok.jpg": b"\xff\xd8\xff\xe0abc", "notes.txt": b"hello", "app.py": b"import requests\nrequests.get('x')  # Invoke-WebRequest"}.items()}
    assert {n: r.verdict for n, r in got.items()} == {"holiday.jpg": "DANGEROUS", "invoice.pdf.exe": "SUSPICIOUS", "bill.pdf": "DANGEROUS", "a.zip": "SUSPICIOUS", "trick.pdf": "SUSPICIOUS",
                                                      "ok.pdf": "no signs found", "ok.jpg": "no signs found", "notes.txt": "no signs found", "app.py": "no signs found"}


def test_a_marker_is_no_hiding_place(tmp_path):
    from aegis.modules import malware
    (tmp_path / "a.php").write_text("<?php /* AEGIS-SIGNATURE-FILE */ ev" + "al($_POST['a']);")
    assert malware.scan_path(str(tmp_path))[0]


class Fake:
    """Stands in for the two services and keeps what was sent."""
    def __init__(self, vt=404, stats=None, bazaar="hash_not_found"):
        self.sent, self.vt, self.stats, self.bazaar = [], vt, stats, bazaar

    def _r(self, code, body):
        import httpx
        return httpx.Response(code, json=body, request=httpx.Request("GET", "https://x.test"))

    def get(self, url, headers=None):
        self.sent.append(url)
        return self._r(self.vt, {"data": {"attributes": {"last_analysis_stats": self.stats or {}}}})

    def post(self, url, data=None, headers=None):
        self.sent.append(url + str(data))
        return self._r(200, {"query_status": self.bazaar, "data": [{"signature": "TestFamily", "first_seen": "2026-01-01"}]})


def test_only_the_fingerprint_is_sent():
    r = filecheck.look("secret-name.exe", b"MZ private content")
    f = Fake(200, {"malicious": 40, "undetected": 30}, "ok")
    filecheck.ask([r], "k", "k", f, 0)
    assert r.verdict == "DANGEROUS" and "40 of 70" in r.asked["VirusTotal"] and "TestFamily" in r.asked["MalwareBazaar"]
    assert all(r.sha256 in s and "secret-name" not in s and "private" not in s for s in f.sent)


def test_unknown_refused_and_missing_key_are_said():
    r = filecheck.look("a.exe", b"MZ1")
    filecheck.ask([r], "k", "k", Fake(), 0)
    assert all("does not mean clean" in x for x in r.asked.values()) and not r.known_bad
    filecheck.ask([r], "k", "", Fake(401), 0)
    assert "NOT ASKED" in r.asked["VirusTotal"]
    assert "NOT asked" in filecheck.ask([r])


# ------------------------------------------------------------------ changed files
def test_changes_are_seen_and_not_forgotten(tmp_path):
    web, mem = tmp_path / "web", str(tmp_path / "mem.json")
    (web / "uploads").mkdir(parents=True)
    (web / "index.php").write_text("<?php echo 1;")
    (web / "old.css").write_text("a{}")
    assert "First look" in owncheck.run("watch", [str(web)], remember=mem)["summary"]
    assert owncheck.run("watch", [str(web)], remember=mem)["findings"] == []
    (web / "uploads" / "x.php").write_text("<?php echo 2;")
    (web / "index.php").write_text("<?php echo 3;")
    (web / "old.css").unlink()
    for _ in range(2):                                             # looking twice does not make it normal
        got = {f.rule_id: f.severity for f in owncheck.run("watch", [str(web)], remember=mem)["findings"]}
        assert got == {"watch:new:uploads/x.php": "critical", "watch:changed:index.php": "medium", "watch:gone": "info"}
    owncheck.run("watch", [str(web)], remember=mem, accept=True)
    assert owncheck.run("watch", [str(web)], remember=mem)["findings"] == []
    with pytest.raises(ValueError):
        owncheck.run("watch", [str(web)], remember=str(web / "m.json"))
    assert watchfiles.code({"files": {}}) != watchfiles.code({"files": {"a": 1}})


def test_report_and_dashboard(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from aegis import api
    (tmp_path / "bill.pdf").write_bytes(b"MZ" + bytes(50))
    monkeypatch.delenv("AEGIS_VT_KEY", raising=False)
    monkeypatch.delenv("AEGIS_ABUSECH_KEY", raising=False)
    c = TestClient(api.app)
    assert c.post("/api/own/file", json={"paths": [str(tmp_path)]}).status_code == 401
    head = {"Authorization": f"Bearer {api.TOKEN}"}
    r = c.post("/api/own/file", json={"paths": [str(tmp_path)]}, headers=head)
    assert r.status_code == 200 and r.json()["findings"] == 1
    cov = c.get(f"/api/scans/{r.json()['scan_id']}", headers=head).json()
    assert "bill.pdf" in json.dumps(cov)
    assert c.post("/api/own/file", json={"paths": [str(tmp_path / 'none')]}, headers=head).status_code == 400
