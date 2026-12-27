"""Small throw-away shop for tests, on 127.0.0.1 only: one database hole, one script hole, a forgotten backup, and two old service greetings (ports 2121 and 2222).
    python exposure_site.py PORT [c]      c = answers every address with a page of changing length"""
import sqlite3,sys,socketserver,threading,secrets
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs
CATCH=len(sys.argv)>2
db=sqlite3.connect(":memory:",check_same_thread=False);db.executescript("create table b(id int,name text);insert into b values(1,'red'),(2,'blue');")
L=threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(s,*a):pass
    def out(s,b,c=200,t="text/html"):
        b=b.encode();s.send_response(c);s.send_header("Content-Type",t);s.send_header("Content-Length",str(len(b)));s.end_headers();s.wfile.write(b)
    def do_GET(s):
        u=urlparse(s.path);q={k:v[0] for k,v in parse_qs(u.query).items()}
        if u.path=="/":return s.out("<h1>Shop</h1><a href='/book?id=1'>1</a> <a href='/find?q=red'>find</a><form action='/safe' method=get><input name=w></form>")
        if u.path=="/book":
            try:
                with L: r=db.execute("select name from b where id="+q.get("id","0")).fetchall()
                return s.out("<p>"+", ".join(str(x[0]) for x in r)+"</p>")
            except Exception as e:return s.out("SQL error: near sqlite3.OperationalError "+str(e),500)
        if u.path=="/find":return s.out("<p>You searched "+q.get("q","")+"</p>")
        if u.path=="/safe":return s.out("<p>ok</p>")
        if u.path=="/backup.sql":return s.out("INSERT INTO users VALUES(1);"*20,t="application/sql")
        if u.path=="/admin":return s.out("<h1>Admin area</h1>"+"x"*300)
        s.out("<h1>Shop app</h1>"+(secrets.token_hex(secrets.randbelow(300)) if CATCH else "not found"),200 if CATCH else 404)
def greet(port,text):
    class G(socketserver.BaseRequestHandler):
        def handle(s):
            try:s.request.sendall(text);s.request.settimeout(3);s.request.recv(200)
            except Exception:pass
    socketserver.ThreadingTCPServer.allow_reuse_address=True
    threading.Thread(target=socketserver.ThreadingTCPServer(("127.0.0.1",port),G).serve_forever,daemon=True).start()
if not CATCH:
    greet(2121,b"220 (vsFTPd 2.3.4)\r\n");greet(2222,b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n");greet(3333,b"\x01\x02\x03")
ThreadingHTTPServer(("127.0.0.1",int(sys.argv[1])),H).serve_forever()
