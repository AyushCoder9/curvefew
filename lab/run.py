#!/usr/bin/env python3
"""Runs real program versions in containers and writes down two things for each:
what it offers when it connects, and whether it really gets into nginx under each rule.

    python3 lab/run.py                 everything that has no result yet
    python3 lab/run.py "Java 8" curl   only names containing one of these words
    python3 lab/run.py --again         everything, from scratch

Results go to lab/results/, one file per program. Images are removed after use unless --keep is given.
"""
import concurrent.futures as cf
import datetime as dt
import json
import pathlib
import re
import socket
import subprocess
import sys
import threading

HERE = pathlib.Path(__file__).parent
OUT = HERE / "results"
NET, SERVER = "curvefew-lab", "curvefew-lab-nginx"
NGINX = "nginx:1.31-alpine-slim"
HOST = "host.docker.internal"

# rule: (certificates, lines). The order is the order of the ports.
RULES = {
    "legacy": (["p256", "rsa2048"], "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; ssl_ciphers ALL:!aNULL:!eNULL:@SECLEVEL=0;"),
    "modern-ciphers": (["p256", "rsa2048"], "ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;"),
    "p384-certificate": (["p384"], ""),
    "no-p256": (["p384", "rsa3072"], "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;"),
    "tls13-only": (["p384", "rsa3072"], "ssl_protocols TLSv1.3;"),
    "post-quantum-only": (["p384", "rsa3072"], "ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;"),
    "post-quantum-certificate": (["mldsa65"], "ssl_protocols TLSv1.3;"),
}
PORTS = {rule: 9001 + i for i, rule in enumerate(RULES)}

PY = """import socket,ssl,sys
for h in sys.argv[1:]:
  a,p=h.rsplit(':',1)
  try:
    c=ssl.create_default_context();c.check_hostname=False;c.verify_mode=ssl.CERT_NONE
    s=c.wrap_socket(socket.create_connection((a,int(p)),6),server_hostname='lab.test');print('R',p,'OK');s.close()
  except Exception as e: print('R',p,'NO',e)
print('LIB',ssl.OPENSSL_VERSION)"""
JS = """const t=require('tls'),A=process.argv.slice(1);(async()=>{for(const h of A){const i=h.lastIndexOf(':'),p=h.slice(i+1);
await new Promise(r=>{let d=0;const f=x=>{if(!d){d=1;console.log('R',p,x);s.destroy();r()}};
const s=t.connect({port:+p,host:h.slice(0,i),servername:'lab.test',rejectUnauthorized:false},()=>f('OK'));s.on('error',e=>f('NO '+e.message));setTimeout(()=>f('NO timeout'),6000)})}
console.log('LIB '+(process.versions.boringssl?'BoringSSL':'OpenSSL '+process.versions.openssl));process.exit(0)})()"""
PHP = """foreach(array_slice($argv,1) as $h){$p=substr(strrchr($h,':'),1);$c=stream_context_create(['ssl'=>['verify_peer'=>false,'verify_peer_name'=>false,'peer_name'=>'lab.test']]);
$s=@stream_socket_client("tls://$h",$e,$m,6,STREAM_CLIENT_CONNECT,$c);echo "R $p ".($s?'OK':'NO')."\\n";} echo 'LIB '.OPENSSL_VERSION_TEXT."\\n";"""
RB = """require 'openssl';require 'socket';ARGV.each{|h| a,p=h.split(':'); begin; c=OpenSSL::SSL::SSLContext.new; c.verify_mode=OpenSSL::SSL::VERIFY_NONE
s=OpenSSL::SSL::SSLSocket.new(TCPSocket.new(a,p.to_i),c); s.hostname='lab.test'; s.connect; puts "R #{p} OK"; s.close; rescue => e; puts "R #{p} NO #{e.message}"; end }
puts 'LIB '+OpenSSL::OPENSSL_LIBRARY_VERSION"""
CURL = 'for h in "$@"; do p=${h##*:}; if curl -sk -m 6 -o /dev/null https://$h/; then echo R $p OK; else echo R $p NO; fi; done; echo LIB $(curl -V | head -1 | grep -oE "(OpenSSL|LibreSSL|mbedTLS|GnuTLS|BoringSSL)/[^ ]*" | tail -1)'
OSSL = """apk add --no-cache openssl >/dev/null 2>&1; for h in "$@"; do p=${h##*:}; if echo | timeout 6 openssl s_client -connect $h -servername lab.test 2>/dev/null | grep -qE 'Cipher is [A-Z]'; then echo R $p OK; else echo R $p NO; fi; done; echo LIB $(openssl version)"""
GNU = """apk add --no-cache gnutls-utils >/dev/null 2>&1; for h in "$@"; do p=${h##*:}; if echo | timeout 6 gnutls-cli --insecure --sni-hostname lab.test -p $p ${h%:*} 2>&1 | grep -q 'Handshake was completed'; then echo R $p OK; else echo R $p NO; fi; done; echo LIB GnuTLS $(gnutls-cli --version | head -1 | grep -oE '[0-9.]+$')"""
JAVA = "/src/C.java"
GO = "export CGO_ENABLED=0; cd /tmp && cp /src/client.go . && (go mod init c >/dev/null 2>&1; go build -o c client.go) && ./c \"$@\"; echo LIB crypto/tls $(go version | cut -d' ' -f3)"
ERL = """ssl:start(),lists:foreach(fun(H)->[A,P]=string:tokens(H,":"),R=ssl:connect(A,list_to_integer(P),[{verify,verify_none},{server_name_indication,"lab.test"}],6000),
io:format("R ~s ~s~n",[P,case R of {ok,_}->"OK";_->"NO" end]) end,init:get_plain_arguments()),io:format("LIB Erlang ssl ~s~n",[proplists:get_value(ssl_app,ssl:versions())]),halt()."""
DENO = """for(const h of Deno.args){const [a,p]=h.split(':');try{const s=await Deno.connectTls({hostname:a,port:+p,caCerts:[]});await s.handshake();console.log('R',p,'OK');s.close()}catch(e){console.log('R',p,/certificate|CaUsed|UnknownIssuer|NotValidForName/i.test(String(e))?'OK':'NO',String(e).slice(0,80))}}console.log('LIB rustls')"""


def catalog():
    """name: (image, command). The container gets host:port pairs as extra arguments."""
    c = {}
    for v in "3.5 3.6 3.7 3.8 3.9 3.10 3.11 3.12 3.13 3.14".split():
        c[f"Python {v}"] = (f"python:{v}-alpine", ["python", "-c", PY])
    for v in "8 10 12 14 16 18 20 22 24 26".split():
        c[f"Node {v}"] = (f"node:{v}-alpine", ["node", "-e", JS])
    for v in "7.1 7.2 7.3 7.4 8.0 8.1 8.2 8.3 8.4 8.5".split():
        c[f"PHP {v}"] = (f"php:{v}-cli-alpine", ["php", "-r", PHP, "--"])
    for v in "2.3 2.4 2.5 2.6 2.7 3.0 3.1 3.2 3.3 3.4 4.0".split():
        c[f"Ruby {v}"] = (f"ruby:{v}-alpine", ["ruby", "-e", RB])
    for v in "8 11 17 21 25 26 27".split():
        c[f"Java {v}"] = (f"eclipse-temurin:{v}-jre", ["java", "-cp", "/src/classes", "C"])
    for v in "7.55.0 7.65.3 7.72.0 7.79.1 7.83.1 7.88.1 8.0.1 8.5.0 8.9.1 8.12.1 8.15.0 8.17.0".split():
        c[f"curl {v}"] = (f"curlimages/curl:{v}", ["sh", "-c", CURL, "sh"])
    for v in "3.9 3.11 3.12 3.14 3.16 3.17 3.19 3.20 3.22 3.23".split():
        c[f"OpenSSL (Alpine {v})"] = (f"alpine:{v}", ["sh", "-c", OSSL, "sh"])
    for v in "3.12 3.17 3.20 3.23".split():
        c[f"GnuTLS (Alpine {v})"] = (f"alpine:{v}", ["sh", "-c", GNU, "sh"])
    for v in "1.12 1.14 1.16 1.17 1.18 1.19 1.20 1.21 1.22 1.23 1.24 1.25 1.26 1.27".split():
        c[f"Go {v}"] = (f"golang:{v}-alpine", ["sh", "-c", GO, "sh"])
    for v in "21 23 25 26 27 28".split():
        c[f"Erlang {v}"] = (f"erlang:{v}-alpine", ["erl", "-noshell", "-eval", ERL, "-extra"])
    for v in "1.0.36 1.1.45 1.2.20 1.3.3".split():
        c[f"Bun {v}"] = (f"oven/bun:{v}-alpine", ["bun", "-e", JS])
    for v in "1.40.0 1.46.3 2.0.0 2.2.0 2.5.0".split():
        c[f"Deno {v}"] = (f"denoland/deno:alpine-{v}", ["deno", "eval", DENO])
    return c


def sh(*a, timeout=60, **k):
    return subprocess.run(a, capture_output=True, text=True, timeout=timeout, **k)


def start_server():
    """nginx with one port per rule, and throwaway certificates made inside the container's volume."""
    work = pathlib.Path(sh("mktemp", "-d").stdout.strip())
    work.chmod(0o755)
    make = {"p256": "-newkey ec -pkeyopt ec_paramgen_curve:P-256", "p384": "-newkey ec -pkeyopt ec_paramgen_curve:P-384",
            "rsa2048": "-newkey rsa:2048", "rsa3072": "-newkey rsa:3072", "mldsa65": "-newkey ML-DSA-65"}
    script = "apk add --no-cache openssl >/dev/null 2>&1; " + " ".join(
        f"openssl req -x509 -nodes {a} -keyout /w/{n}.key -out /w/{n}.pem -days 30 -subj /CN=lab.test 2>/dev/null;" for n, a in make.items()) + " chmod a+r /w/*"
    sh("docker", "run", "--rm", "-v", f"{work}:/w", "alpine:3.23", "sh", "-c", script, timeout=300)
    conf = ["worker_processes 1; error_log /dev/stderr crit; events { worker_connections 512; }", "http { access_log off; ssl_session_tickets off; ssl_session_cache off;"]
    for rule, (certs, lines) in RULES.items():
        pairs = " ".join(f"ssl_certificate /w/{k}.pem; ssl_certificate_key /w/{k}.key;" for k in certs)
        conf.append(f" server {{ listen {PORTS[rule]} ssl; {pairs} {lines} return 200 ok; }}")
    (work / "nginx.conf").write_text("\n".join(conf + ["}\n"]))
    sh("docker", "rm", "-f", SERVER)
    sh("docker", "network", "create", NET)
    r = sh("docker", "run", "-d", "--name", SERVER, "--network", NET, "-v", f"{work}:/w:ro", "-v", f"{work}/nginx.conf:/etc/nginx/nginx.conf:ro", NGINX, timeout=300)
    if r.returncode:
        sys.exit(r.stderr)
    return sh("docker", "exec", SERVER, "nginx", "-v").stderr.strip().removeprefix("nginx version: ")


class Recorder:
    """Accepts connections, keeps the first message, and hangs up."""

    def __init__(self):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("0.0.0.0", 0))
        self.s.listen(8)
        self.port, self.raw = self.s.getsockname()[1], None
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while self.raw is None:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            c.settimeout(5)
            b = b""
            try:
                while len(b) < 5 or len(b) < 5 + int.from_bytes(b[3:5], "big"):
                    d = c.recv(65536)
                    if not d:
                        break
                    b += d
            except OSError:
                pass
            if b[:1] == b"\x16" and len(b) >= 5 + int.from_bytes(b[3:5], "big"):
                self.raw = b.hex()
            c.close()


def one(name, image, command, keep):
    if sh("docker", "pull", "-q", image, timeout=900).returncode:
        return name, "no image"
    rec = Recorder()
    base = ["docker", "run", "--rm", "--network", NET, "--add-host", f"{HOST}:host-gateway", "-v", f"{HERE / 'src'}:/src:ro", "--entrypoint", command[0], image, *command[1:]]
    try:
        sh(*base, f"{HOST}:{rec.port}", timeout=240)
        r = sh(*base, *[f"{SERVER}:{p}" for p in PORTS.values()], timeout=240)
    except subprocess.TimeoutExpired:
        return name, "timed out"
    finally:
        rec.s.close()
        if not keep:
            sh("docker", "rmi", image)
    text = r.stdout + r.stderr
    got = {int(m[1]): m[2] == "OK" for m in re.finditer(r"^R (\d+) (OK|NO)", text, re.M)}
    lib = re.search(r"^LIB (.+)$", text, re.M)
    if not rec.raw or len(got) != len(PORTS):
        return name, "no data: " + text.strip()[-160:].replace("\n", " ")
    out = {"name": name, "library": lib[1].strip() if lib else "", "image": image, "date": dt.date.today().isoformat(), "server": VERSION,
           "raw": rec.raw, "real": {rule: got[p] for rule, p in PORTS.items()}}
    (OUT / (re.sub(r"[^a-z0-9.]+", "-", name.lower()).strip("-") + ".json")).write_text(json.dumps(out, indent=1) + "\n")
    return name, "".join("Y" if got[p] else "." for p in PORTS.values()) + "  " + out["library"]


if __name__ == "__main__":
    args = sys.argv[1:]
    keep, again = "--keep" in args, "--again" in args
    words = [a for a in args if not a.startswith("--")]
    OUT.mkdir(exist_ok=True)
    done = {json.loads(p.read_text())["name"] for p in OUT.glob("*.json")}
    todo = {n: v for n, v in catalog().items() if (any(w.lower() in n.lower() for w in words) if words else again or n not in done)}
    if any(n.startswith("Java") for n in todo):
        sh("docker", "run", "--rm", "-v", f"{HERE / 'src'}:/src", "-w", "/src", "eclipse-temurin:21-jdk-alpine", "javac", "--release", "8", "-nowarn", "-d", "classes", "C.java", timeout=900)
    VERSION = start_server()
    print(f"{len(todo)} programs against {VERSION}. Rules: {', '.join(RULES)}", flush=True)
    try:
        with cf.ThreadPoolExecutor(4) as pool:
            for f in cf.as_completed([pool.submit(one, n, i, c, keep) for n, (i, c) in todo.items()]):
                print("%-26s %s" % f.result(), flush=True)
    finally:
        sh("docker", "rm", "-f", SERVER)
        sh("docker", "network", "rm", NET)
