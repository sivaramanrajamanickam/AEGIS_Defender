"""Reading addresses from source code, and the small helpers of the 'every mode' and 'known products' tests."""
import base64
from types import SimpleNamespace

import httpx

from aegis import sourcemap
from aegis.modules import deep, products


def test_python_routes_with_options_and_dangerous_addresses(tmp_path):
    (tmp_path / "app.py").write_text('''
@app.route('/preview', methods=['GET', 'POST'])
def preview():
    if request.method == 'POST':
        text = request.form.get('content', '')
        mode = request.form.get('render_mode', 'plain')
        if mode == 'template':
            return render(text)
    return 'x'

@app.route('/reset_db', methods=['POST'])
def reset_db():
    return 'gone'

@app.route('/import', methods=['POST'])
def imp():
    root = etree.fromstring(request.data)
    def txt(tag):
        return root.find(tag).text
    return txt('title') + root.findtext('.//author')
''')
    r = {(x["method"], x["path"]): x for x in sourcemap.routes(str(tmp_path))}
    assert r["POST", "/preview"]["params"] == ["content", "render_mode"] and "template" in r["POST", "/preview"]["choices"]["render_mode"]
    assert r["POST", "/reset_db"]["danger"] and not r["POST", "/preview"]["danger"]
    assert set(r["POST", "/import"]["tags"]) >= {"title", "author"} and r["POST", "/import"]["raw"]


def test_folders_passed_on_to_other_programs(tmp_path):
    (tmp_path / "Dockerfile").write_text("RUN echo 'ProxyPass /struts/ http://struts:8080/' > x.conf\n")
    (tmp_path / "nginx.conf").write_text("location /mail/ {\n proxy_pass http://mail:8025/;\n}\n")
    assert set(sourcemap.proxied(tmp_path)) == {"/struts/", "/mail/"}


def _r(status=200, headers=None, text=""):
    return httpx.Response(status, headers=headers or {}, text=text, request=httpx.Request("GET", "http://127.0.0.1/x"))


def test_where_a_browser_would_go():
    h = deep.HOST
    for loc in (f"https://{h}/x", f"//{h}/x", f"https:{h}/x", f"/\\{h}/x"):
        assert deep.goes_to(_r(302, {"location": loc}))[0], loc
    for loc in ("/home", f"/go?to=https://{h}/", f"https://good.test/?{h}", h):
        assert not deep.goes_to(_r(302, {"location": loc}))[0], loc
    assert deep.goes_to(_r(text=f'<meta http-equiv="refresh" content="0;url=https://{h}/x">'))[0]
    assert not deep.goes_to(_r(text=f"<p>You asked for https://{h}/x</p>"))[0]


def test_pages_that_give_away_too_much():
    g = deep.Deep.gives_away
    js = {"content-type": "application/json"}
    assert "secret_key" in g(_r(headers=js, text='{"secret_key": "k-81hd72hs"}'))
    assert "settings" in g(_r(headers=js, text='{"database": "x", "host": "db", "php_version": "8"}'))
    assert "dump" in g(_r(text="-- MySQL dump 10.13\nCREATE TABLE a (b int);"))
    assert g(httpx.Response(200, content=b"PK\x03\x04abc", request=httpx.Request("GET", "http://127.0.0.1/b")))
    html = {"content-type": "text/html"}
    assert not g(_r(headers=html, text="<pre>password=\"javadude99\" secret_key = 'example-1'</pre><p>Set secret_key to your own value.</p>"))
    assert not g(_r(headers=js, text='{"name": "Aina", "token": "***", "password": null}')) and not g(_r(404, js, '{"secret_key": "k-81hd72hs"}'))


def test_new_error_words_only():
    assert deep.new_error("Reset Error", "Reset done", "Reset done") and not deep.new_error("Reset Error", "Reset Error")


def test_attachments_in_the_test_mailbox_are_decoded():
    part = {"Headers": {"Content-Transfer-Encoding": ["base64"]}, "Body": base64.b64encode(b"root:x:0:0:").decode()}
    assert "root:x:0:0:" in products._decoded({"Content": {"Headers": {}, "Body": "hello"}, "MIME": {"Parts": [part]}})


def test_versions_are_compared_as_numbers():
    p = products.Products(SimpleNamespace(_auth={}, host="h", base="http://h"), [])
    p.names = {"/a/": ("phpmyadmin", "4.8.1"), "/b/": ("phpmyadmin", "4.10.0"), "/c/": ("phpmyadmin", "")}
    import asyncio
    asyncio.run(p.versions())
    assert [f.cve for f in p.out] == [["CVE-2018-12613"]] and p.out[0].verification == "likely"
