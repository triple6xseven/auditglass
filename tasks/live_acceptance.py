"""Real, controlled local HTTP/TLS lab: no external requests."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import pathlib
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time

EXE = pathlib.Path(sys.argv[1]).resolve(strict=True)
OUT = pathlib.Path(sys.argv[2])
requests = []
lock = threading.Lock()
SECRET = "SYNTHETIC_LAB_COOKIE_VALUE_DO_NOT_REPORT"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_HEAD(self):
        self.respond(False)
    def do_GET(self):
        self.respond(True)
    def respond(self, write_body):
        with lock:
            requests.append((self.command,self.path,bool(self.headers.get("Cookie")),bool(self.headers.get("Authorization"))))
        status = 302 if self.path == "/redirect" else 200
        self.send_response(status)
        self.send_header("Content-Type","text/html; charset=utf-8")
        if self.path == "/hardened":
            self.send_header("Strict-Transport-Security","max-age=31536000")
            self.send_header("Content-Security-Policy","default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Set-Cookie",f"fixture={SECRET}; Secure; HttpOnly; SameSite=Lax")
        elif self.path == "/redirect":
            self.send_header("Location","/hardened")
        else:
            self.send_header("Set-Cookie",f"fixture={SECRET}")
        if self.path == "/delay":
            time.sleep(.15)
        body=b"SYNTHETIC_BODY_VALUE_DO_NOT_REPORT"
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        if write_body:
            try: self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError): pass

def start(server):
    t=threading.Thread(target=server.serve_forever,daemon=True)
    t.start()
    return t

def invoke(url,*,get=False,approved=True,expect=0):
    argv=[str(EXE),"--url",url]
    if approved: argv+=["--i-own-target"]
    if get: argv+=["--get"]
    r=subprocess.run(argv,capture_output=True,timeout=12)
    if r.returncode!=expect:
        raise AssertionError(f"Unexpected check status {r.returncode}")
    if SECRET.encode() in r.stdout+r.stderr or b"SYNTHETIC_BODY_VALUE" in r.stdout+r.stderr:
        raise AssertionError("Raw content leaked")
    return json.loads(r.stdout) if expect==0 else None

http=ThreadingHTTPServer(("127.0.0.1",0),Handler)
http.daemon_threads=True
start(http)
origin=f"http://127.0.0.1:{http.server_port}"
try:
    invoke(origin+"/weak",approved=False,expect=2)
    assert not requests, "unauthorized request reached server"
    weak=invoke(origin+"/weak")
    good=invoke(origin+"/hardened")
    redirect=invoke(origin+"/redirect")
    delayed=invoke(origin+"/delay",get=True)
    ids=lambda result:{r["id"] for r in result["findings"]}
    assert {"cookie.secure","cookie.httponly","cookie.samesite","doc.csp","mime.nosniff"}<=ids(weak)
    assert not ids(good)&{"cookie.secure","cookie.httponly","cookie.samesite","doc.csp","mime.nosniff"}
    assert redirect["status"]==302 and delayed["status"]==200
    assert delayed["elapsed_ms"]>=100
    assert requests==[("HEAD","/weak",False,False),("HEAD","/hardened",False,False),("HEAD","/redirect",False,False),("GET","/delay",False,False)], requests
finally:
    http.shutdown(); http.server_close()

tls_rejected=False
openssl=shutil.which("openssl")
if openssl:
    with tempfile.TemporaryDirectory(prefix="auditglass-real-lab-") as scratch:
        root=pathlib.Path(scratch)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],capture_output=True,check=True,timeout=20)
        tls=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert,key)
        tls.socket=ctx.wrap_socket(tls.socket, server_side=True)
        start(tls)
        try:
            count=len(requests)
            invoke(f"https://127.0.0.1:{tls.server_port}/hardened",expect=2)
            assert len(requests)==count, "untrusted TLS was allowed to reach HTTP handler"
            tls_rejected=True
        finally:
            tls.shutdown();tls.server_close()
result={"actual_http_requests":len(requests),"weak_findings":sorted(ids(weak)),"hardened_findings":sorted(ids(good)),"redirect_status":redirect["status"],"delay_observed_ms":delayed["elapsed_ms"],"untrusted_tls_rejected":tls_rejected}
OUT.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
print(json.dumps(result))
