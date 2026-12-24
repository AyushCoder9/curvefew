package box

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/caddy"
	"github.com/AyushCoder9/curvefew/internal/certs"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

func randomCaddy(r *rand.Rand, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "s%d.test:%d {\n\ttls /etc/%s.pem /etc/x.key {\n", i, 8100+i, []string{rules.CertP256, rules.CertP384, rules.CertRSA3072, rules.CertRSA2048}[r.Intn(4)])
		if r.Intn(3) > 0 {
			b.WriteString("\t\tprotocols " + []string{"tls1.2", "tls1.3", "tls1.2 tls1.2", "tls1.2 tls1.3"}[r.Intn(4)] + "\n")
		}
		if r.Intn(3) > 0 {
			b.WriteString("\t\tcurves " + strings.Join(pick(r, []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}, 1), " ") + "\n")
		}
		if r.Intn(3) > 0 {
			b.WriteString("\t\tciphers " + strings.Join(pick(r, []string{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"}, 1), " ") + "\n")
		}
		b.WriteString("\t}\n}\n")
	}
	return b.String()
}

func TestRulesAgreeWithCaddy(t *testing.T) {
	r := needDocker(t)
	parsed, err := caddy.Parse(randomCaddy(r, 60), nginx.KindFromName, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sites []site
	var list []int
	for i, p := range parsed {
		list = append(list, 8100+i)
		sites = append(sites, site{8100 + i, certs.Host, p.Settings})
	}
	compare(t, r, rules.Caddy, caddy.Render(parsed, 8100, certs.Host), list, sites)
}

func randomSSH(r *rand.Rand) string {
	kex := strings.Fields("mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 diffie-hellman-group-exchange-sha256 diffie-hellman-group14-sha1")
	enc := strings.Fields("chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com aes256-ctr aes128-ctr aes256-cbc 3des-cbc")
	mac := strings.Fields("hmac-sha2-256-etm@openssh.com hmac-sha2-512 hmac-sha1 umac-64@openssh.com hmac-md5")
	key := strings.Fields("ssh-ed25519 ecdsa-sha2-nistp256 rsa-sha2-512 rsa-sha2-256 ssh-rsa")
	out := ""
	for name, list := range map[string][]string{"KexAlgorithms": kex, "Ciphers": enc, "MACs": mac, "HostKeyAlgorithms": key} {
		if r.Intn(4) > 0 {
			out += name + " " + []string{"", "", "+", "^", "-"}[r.Intn(5)] + strings.Join(pick(r, list, 1), ",") + "\n"
		}
	}
	for _, k := range pick(r, []string{"rsa", "ecdsa", "ed25519"}, 1) {
		out += "HostKey /etc/ssh/ssh_host_" + k + "_key\n"
	}
	return out
}

func TestRulesAgreeWithOpenSSH(t *testing.T) {
	r := needDocker(t)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Minute)
	defer stop()
	lab := ssh.Programs()
	asked, accepted, wrong := 0, 0, 0
	servers := 12
	if testing.Short() {
		servers = 2
	}
	for range servers {
		var want *ssh.Settings
		for want == nil { // some random lists remove everything, or leave no key for any method
			if s, err := ssh.Read(randomSSH(r), "", nil); err == nil && len(s.HostKeys) > 0 {
				want = s
			}
		}
		s, err := Serve(ctx, rules.SSH, "", want.Render(8100), []int{8100})
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		limit := make(chan struct{}, 24)
		for i := range 800 {
			c := *lab[r.Intn(len(lab))].Shape
			if i%3 > 0 {
				c.Kex, c.HostKeys, c.Ciphers, c.MACs = pick(r, c.Kex, 1), pick(r, c.HostKeys, 1), pick(r, c.Ciphers, 1), pick(r, c.MACs, 1)
				if c.Back != nil {
					c.Back = &ssh.Back{Ciphers: pick(r, c.Back.Ciphers, 1), MACs: pick(r, c.Back.MACs, 1)}
				}
			}
			wg.Go(func() {
				limit <- struct{}{}
				defer func() { <-limit }()
				var got rules.Outcome
				var err error
				for range 3 {
					var conn net.Conn
					if conn, err = s.Dial(ctx, 8100); err == nil {
						if got, err = ssh.Ask(conn, &c); err == nil {
							break
						}
					}
				}
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					t.Error(err)
					return
				}
				if asked++; got.OK {
					accepted++
				}
				if p := ssh.Predict(&c, want); p != got {
					if wrong++; wrong < 6 {
						t.Logf("rules %+v\nserver %+v\nclient %+v\nsettings %+v", p, got, c, *want)
					}
				}
			})
		}
		wg.Wait()
		s.Close()
	}
	t.Logf("%d questions, accepted %d, wrong %d", asked, accepted, wrong)
	if wrong > 0 {
		t.Error("the rules disagree with the real server")
	}
}

// Every answer above depends on the host keys being usable, so check that a plain setup accepts everyone.
func TestOpenSSHAcceptsItsOwnClients(t *testing.T) {
	needDocker(t)
	s, err := ssh.Read("", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	box, err := Serve(t.Context(), rules.SSH, "", s.Render(8100), []int{8100})
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	for _, p := range ssh.Programs() {
		conn, err := box.Dial(t.Context(), 8100)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ssh.Ask(conn, p.Shape)
		if want := ssh.Predict(p.Shape, s); err != nil || got != want {
			t.Errorf("%s: %+v, expected %+v (%v)", p.Name, got, want, err)
		}
	}
}
