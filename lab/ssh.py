#!/usr/bin/env python3
"""The same test as run.py, for SSH. Each real program connects to a real OpenSSH server under each rule.
The server's own log says which key exchange they agreed on, and whether it finished.

    python3 lab/ssh.py                 everything that has no result yet
    python3 lab/ssh.py OpenSSH Go      only names containing one of these words
    python3 lab/ssh.py --again         everything, from scratch

Results go to lab/ssh/, one file per program.
"""
import datetime as dt
import json
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

from run import HOST, sh

OUT = pathlib.Path(__file__).parent / "ssh"
NET, SERVER = "curvefew-lab-ssh", "curvefew-lab-sshd"
IMAGE = "linuxserver/openssh-server:version-10.3_p1-r2"

PQ = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
OLD_KEX = "diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1"
# rule: (host keys, lines). The order is the order of the ports.
RULES = {
    "legacy": (["ed25519", "ecdsa", "rsa"], f"KexAlgorithms +{OLD_KEX}\nCiphers +aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc\nMACs +hmac-md5\nHostKeyAlgorithms +ssh-rsa\n"),
    "defaults": (["ed25519", "ecdsa", "rsa"], ""),
    "modern-ciphers": (["ed25519", "ecdsa", "rsa"], "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com\n"),
    "ed25519-only": (["ed25519"], ""),
    "post-quantum-only": (["ed25519", "ecdsa", "rsa"], f"KexAlgorithms {PQ}\n"),
    "ml-kem-only": (["ed25519", "ecdsa", "rsa"], "KexAlgorithms mlkem768x25519-sha256\n"),
}
PORTS = {rule: 9101 + i for i, rule in enumerate(RULES)}

# Every command gets host and port as $1 and $2, and may fail to log in. Only the key exchange matters.
OPENSSH = "ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=6 -p $2 lab@$1 true"
PARAMIKO = """import paramiko,socket,sys
t=paramiko.Transport(socket.create_connection((sys.argv[1],int(sys.argv[2])),6)); t.start_client(timeout=8); t.close()"""
ASYNC = """import asyncio,asyncssh,sys
async def main(): await asyncssh.connect(sys.argv[1],int(sys.argv[2]),known_hosts=None,username='lab',password='x',client_keys=None,config=None,agent_path=None)
asyncio.run(main())"""
NODE = """const{Client}=require('/tmp/n/node_modules/ssh2');const c=new Client();c.on('error',()=>process.exit(1)).on('ready',()=>process.exit(0)).connect({host:process.argv[1],port:+process.argv[2],username:'lab',password:'x',readyTimeout:6000})"""
RUBY = """require 'net/ssh';Net::SSH.start(ARGV[0],'lab',port:ARGV[1].to_i,password:'x',non_interactive:true,verify_host_key: :never,timeout:6,config:false,keys:[],use_agent:false){}"""
GO = """package main
import ("golang.org/x/crypto/ssh";"os";"time")
func main(){ssh.Dial("tcp",os.Args[1]+":"+os.Args[2],&ssh.ClientConfig{User:"lab",Auth:[]ssh.AuthMethod{ssh.Password("x")},HostKeyCallback:ssh.InsecureIgnoreHostKey(),Timeout:6*time.Second})}"""
JAVA = """import com.jcraft.jsch.*;public class S{public static void main(String[] a)throws Exception{Session s=new JSch().getSession("lab",a[0],Integer.parseInt(a[1]));s.setPassword("x");s.setConfig("StrictHostKeyChecking","no");s.connect(8000);}}"""


def catalog():
    """name: (image, setup, command). The name's version is replaced by the one the program says it has."""
    c = {}
    for v in "3.9 3.11 3.12 3.14 3.15 3.16 3.17 3.18 3.19 3.20 3.21 3.22 3.23".split():
        c[f"OpenSSH (Alpine {v})"] = (f"alpine:{v}", "apk add --no-cache openssh-client", OPENSSH)
    for v in "16.04 18.04 20.04 22.04 24.04".split():
        c[f"OpenSSH (Ubuntu {v})"] = (f"ubuntu:{v}", "apt-get update; apt-get install -y openssh-client", OPENSSH)
    for v in "3.12 3.17 3.20 3.23".split():
        c[f"Dropbear (Alpine {v})"] = (f"alpine:{v}", "apk add --no-cache dropbear-dbclient || apk add --no-cache dropbear", "echo | dbclient -y -y -p $2 lab@$1 true")
    for v in "3.17 3.20 3.23".split():
        c[f"PuTTY (Alpine {v})"] = (f"alpine:{v}", "apk add --no-cache putty", "echo y | timeout 8 plink -ssh -pw x -P $2 lab@$1 true")
    for v, py in {"2.4.2": "3.8", "2.7.2": "3.9", "2.12.0": "3.11", "3.5.1": "3.13", "4.0.0": "3.13", "5.0.0": "3.14"}.items():
        c[f"Paramiko {v}"] = (f"python:{py}-slim", f"pip install -q six paramiko=={v}", f"cat > /tmp/p.py <<'E'\n{PARAMIKO}\nE\npython /tmp/p.py $1 $2")
    for v, py in {"2.14.2": "3.12", "2.24.0": "3.14"}.items():
        c[f"AsyncSSH {v}"] = (f"python:{py}-slim", f"pip install -q asyncssh=={v}", f"cat > /tmp/p.py <<'E'\n{ASYNC}\nE\npython /tmp/p.py $1 $2")
    for v in "0.8.9 1.11.0 1.16.0".split():
        c[f"Node ssh2 {v}"] = ("node:20-alpine", f"mkdir -p /tmp/n; cd /tmp/n; npm install --silent --ignore-scripts ssh2@{v}", f'node -e "{NODE}" $1 $2')
    for v, rb in {"6.1.0": "2.7", "7.3.0": "3.3"}.items():
        c[f"Ruby net-ssh {v}"] = (f"ruby:{rb}-alpine", f"gem install -q --no-document net-ssh:{v}", f'ruby -e "{RUBY}" $1 $2')
    for v, go in {"0.1.0": "1.27", "0.17.0": "1.27", "0.31.0": "1.27", "0.55.0": "1.27"}.items():
        c[f"Go x/crypto {v}"] = (f"golang:{go}-alpine", f"mkdir -p /tmp/g; cd /tmp/g; cat > main.go <<'E'\n{GO}\nE\ngo mod init g; go get golang.org/x/crypto@v{v}; go build -o g .", "/tmp/g/g $1 $2")
    maven = "https://repo1.maven.org/maven2/com"
    for v, url in {"0.1.55": f"{maven}/jcraft/jsch/0.1.55/jsch-0.1.55.jar", "0.2.21": f"{maven}/github/mwiede/jsch/0.2.21/jsch-0.2.21.jar", "2.27.2": f"{maven}/github/mwiede/jsch/2.27.2/jsch-2.27.2.jar"}.items():
        c[f"JSch {v}"] = ("eclipse-temurin:21-jdk-alpine", f"cd /tmp; wget -q -O j.jar {url}; cat > S.java <<'E'\n{JAVA}\nE\njavac -cp j.jar S.java", "java -cp /tmp/j.jar:/tmp S $1 $2")
    for v in "12 13".split():
        c[f"libssh2 (Debian {v})"] = (f"debian:{v}-slim", "apt-get update; apt-get install -y curl", "curl -sk -m 8 -u lab:x sftp://$1:$2/")
    for v in "22.04 24.04".split():
        c[f"libssh (Ubuntu {v})"] = (f"ubuntu:{v}", "apt-get update; apt-get install -y curl", "curl -sk -m 8 -u lab:x sftp://$1:$2/")
    return c


class Tap:
    """Passes a connection on to the server and keeps what the client says first."""

    def __init__(self, port):
        self.to, self.raw = port, b""
        self.s = socket.create_server(("0.0.0.0", 0))
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            up = socket.create_connection(("127.0.0.1", self.to))
            got = []
            down = threading.Thread(target=self.pump, args=(up, c, None), daemon=True)
            down.start()
            self.pump(c, up, got)
            self.raw = self.raw or b"".join(got)[:16384]

    @staticmethod
    def pump(a, b, keep):
        try:
            while d := a.recv(65536):
                if keep is not None:
                    keep.append(d)
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def start_server():
    work = pathlib.Path(tempfile.mkdtemp(dir="/tmp"))
    work.chmod(0o755)
    starts = []
    for rule, (keys, lines) in RULES.items():
        host = "".join(f"HostKey /keys/{k}\n" for k in keys)
        (work / f"{rule}.conf").write_text(f"Port {PORTS[rule]}\n{host}{lines}LogLevel DEBUG1\nMaxStartups 100\nPerSourcePenalties no\nPidFile none\n")
        starts.append(f"$B -D -E /tmp/{rule}.log -f /w/{rule}.conf &")
    script = ("mkdir -p /keys /var/empty /run/sshd; ssh-keygen -q -t ed25519 -N '' -f /keys/ed25519; ssh-keygen -q -t ecdsa -N '' -f /keys/ecdsa; "
              "ssh-keygen -q -t rsa -b 3072 -N '' -f /keys/rsa; B=$(command -v sshd.pam || command -v sshd); " + " ".join(starts) + " echo ready; wait")
    sh("docker", "rm", "-f", SERVER)
    sh("docker", "network", "create", NET)
    r = sh("docker", "run", "-d", "--name", SERVER, "--network", NET, "-p", f"127.0.0.1::{PORTS['legacy']}", "-v", f"{work}:/w:ro", "--entrypoint", "sh", IMAGE, "-c", script, timeout=600)
    if r.returncode:
        sys.exit(r.stderr)
    for _ in range(60):
        n = sh("docker", "exec", SERVER, "sh", "-c", "grep -l 'Server listening' /tmp/*.log | wc -l").stdout.strip()
        if n == str(len(RULES)):
            break
        time.sleep(0.5)
    else:
        sys.exit(sh("docker", "exec", SERVER, "sh", "-c", "tail -n 3 /tmp/*.log").stdout)
    port = int(sh("docker", "port", SERVER, f"{PORTS['legacy']}/tcp").stdout.split(":")[-1])
    return port, sh("docker", "exec", SERVER, "sh", "-c", "$(command -v sshd.pam || command -v sshd) -V 2>&1 | cut -d, -f1").stdout.strip().replace("_", " ")


def log(rule):
    return sh("docker", "exec", SERVER, "cat", f"/tmp/{rule}.log").stdout


def one(name, image, setup, command, front, version):
    had = sh("docker", "image", "inspect", image).returncode == 0
    if sh("docker", "pull", "-q", image, timeout=900).returncode:
        return "no image"
    box = "curvefew-lab-ssh-client"
    sh("docker", "rm", "-f", box)
    sh("docker", "run", "-d", "--name", box, "--network", NET, "--add-host", f"{HOST}:host-gateway", "--entrypoint", "sleep", image, "1800")
    try:
        r = sh("docker", "exec", box, "sh", "-c", f"({setup}) >/tmp/setup.log 2>&1 || tail -n 5 /tmp/setup.log", timeout=900)
        run = lambda host, port: subprocess.run(["docker", "exec", "-i", box, "sh", "-c", command, "sh", host, str(port)], capture_output=True, text=True, timeout=90, input="")
        tap = Tap(front)
        said = run(HOST, tap.port)
        time.sleep(0.3)
        tap.s.close()
        real, kex = {}, {}
        for rule, port in PORTS.items():
            before = len(log(rule))
            run(SERVER, port)
            time.sleep(0.2)
            new = log(rule)[before:]
            m = re.search(r"kex: algorithm: (\S+)", new)
            real[rule] = "SSH2_MSG_NEWKEYS received" in new or "rekey in after" in new
            if real[rule] and m:
                kex[rule] = m[1]
    except subprocess.TimeoutExpired:
        return "timed out"
    finally:
        sh("docker", "rm", "-f", box)
        if not had:
            sh("docker", "rmi", image)
    if b"\n" not in tap.raw or not real["legacy"]:
        return "no data: " + (r.stdout + said.stderr).strip()[-200:].replace("\n", " ")
    banner = tap.raw.split(b"\n")[0].decode("latin1").strip()
    result = {"name": name, "library": banner.removeprefix("SSH-2.0-"), "image": image, "date": dt.date.today().isoformat(), "server": version, "raw": tap.raw.hex(), "real": real, "kex": kex}
    (OUT / (re.sub(r"[^a-z0-9.]+", "-", name.lower()).strip("-") + ".json")).write_text(json.dumps(result, indent=1) + "\n")
    return "".join("Y" if real[r] else "." for r in RULES) + f"  {banner}  {kex.get('defaults', '')}"


if __name__ == "__main__":
    words = [a for a in sys.argv[1:] if not a.startswith("--")]
    OUT.mkdir(exist_ok=True)
    done = {json.loads(p.read_text())["name"] for p in OUT.glob("*.json")}
    todo = {n: v for n, v in catalog().items() if (any(w.lower() in n.lower() for w in words) if words else "--again" in sys.argv or n not in done)}
    front, version = start_server()
    print(f"{len(todo)} programs against {version}. Rules: {', '.join(RULES)}", flush=True)
    try:
        for n, v in todo.items():  # one at a time, so every line in the server's log has a known owner
            print("%-26s %s" % (n, one(n, *v, front, version)), flush=True)
    finally:
        sh("docker", "rm", "-f", SERVER)
        sh("docker", "network", "rm", NET)
