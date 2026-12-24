package box

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/certs"
	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/envoy"
	"github.com/AyushCoder9/curvefew/internal/haproxy"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/live"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

func pick[T any](r *rand.Rand, from []T, least int) []T {
	l := slices.Clone(from)
	r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return l[:least+r.Intn(len(l)-least+1)]
}

// randomConfig writes a file with two sites on every port, so the default-site rule is tested too.
func randomConfig(r *rand.Rand, ports int) (string, []int) {
	var b strings.Builder
	b.WriteString("worker_processes 2; error_log /dev/stderr crit; pid /tmp/nginx.pid;\nevents { worker_connections 1024; }\nhttp {\n access_log off; ssl_session_cache off; ssl_session_tickets off;\n")
	if r.Intn(2) == 0 {
		b.WriteString(" ssl_prefer_server_ciphers on;\n")
	}
	ciphers := []string{"HIGH:!aNULL:!MD5", "ECDHE+AESGCM:ECDHE+CHACHA20", "ALL:!aNULL:!eNULL:@SECLEVEL=0", "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-SHA:AES256-SHA:AES128-GCM-SHA256", "kRSA+AES:@SECLEVEL=0", "ECDSA+AES", "HIGH:!aNULL:!kRSA:@SECLEVEL=1"}
	curves := []string{"X25519MLKEM768", "X25519", "prime256v1", "secp384r1", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp521r1"}
	protos := []string{"TLSv1.2 TLSv1.3", "TLSv1.3", "TLSv1.2", "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3", "TLSv1 TLSv1.1", "TLSv1.1 TLSv1.3"}
	var list []int
	for i := range ports {
		port := 8100 + i
		list = append(list, port)
		for j, name := range []string{"first.test", "second.test"} {
			fmt.Fprintf(&b, " server {\n  listen %d ssl%s;\n  server_name %s;\n", port, map[bool]string{true: " default_server"}[j == 1 && i%3 == 0], name)
			if r.Intn(6) > 0 {
				fmt.Fprintf(&b, "  ssl_protocols %s;\n", protos[r.Intn(len(protos))])
			}
			if r.Intn(6) > 0 {
				fmt.Fprintf(&b, "  ssl_ciphers \"%s\";\n", ciphers[r.Intn(len(ciphers))])
			}
			if r.Intn(4) > 0 {
				fmt.Fprintf(&b, "  ssl_ecdh_curve %s;\n", tiered(r, pick(r, curves, 1)))
			}
			for _, c := range pick(r, []string{[]string{rules.CertP256, rules.CertP384}[r.Intn(2)], rules.CertRSA2048, rules.CertRSA3072, rules.CertMLDSA65}, 1) {
				fmt.Fprintf(&b, "  ssl_certificate /box/%s.pem; ssl_certificate_key /box/%s.key;\n", c, c)
			}
			b.WriteString("  return 200 ok;\n }\n")
		}
	}
	b.WriteString("}\n")
	return b.String(), list
}

func tiered(r *rand.Rand, list []string) string {
	s := list[0]
	for _, c := range list[1:] {
		s += []string{":", ":", ":", "/"}[r.Intn(4)] + c
	}
	return s
}

func randomClient(r *rand.Rand, base *hello.Shape) *hello.Shape {
	j, _ := json.Marshal(base)
	s := &hello.Shape{}
	_ = json.Unmarshal(j, s)
	s.Ciphers = pick(r, []uint16{0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8, 0xC013, 0xC014, 0xC009, 0xC00A, 0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x009E}, 1)
	groups := pick(r, []uint16{29, 23, 24, 25, 30, 4588, 4589, 4587}, 1)
	sigs := pick(r, []uint16{0x0403, 0x0503, 0x0603, 0x0401, 0x0501, 0x0804, 0x0805, 0x0806, 0x0905, 0x0201, 0x0203}, 1)
	s.Exts = slices.DeleteFunc(s.Exts, func(e hello.Ext) bool {
		return slices.Contains([]uint16{10, 13, 21, 43, 45, 50, 51, 0xfe0d, names.Grease}, e.Type)
	})
	modern := r.Intn(3) > 0
	s.Version = names.TLS12
	if !modern && r.Intn(3) == 0 {
		s.Version = []uint16{names.TLS10, names.TLS11}[r.Intn(2)]
	}
	if modern || r.Intn(12) > 0 {
		s.Exts = append(s.Exts, hello.Ext{Type: 10, List: groups})
	}
	if modern || r.Intn(12) > 0 && s.Version == names.TLS12 {
		s.Exts = append(s.Exts, hello.Ext{Type: 13, List: sigs})
	}
	if r.Intn(4) == 0 && s.Has(13) {
		s.Exts = append(s.Exts, hello.Ext{Type: 50, List: pick(r, []uint16{0x0403, 0x0503, 0x0401, 0x0905, 0x0804, 0x0201}, 1)})
	}
	if modern {
		v := []uint16{names.TLS13}
		if r.Intn(4) > 0 {
			v = append(v, names.TLS12)
		}
		s.Exts = append(s.Exts, hello.Ext{Type: 43, List: v}, hello.Ext{Type: 45, Body: []byte{1, 1}}, hello.Ext{Type: 51, List: groups[:1+r.Intn(min(2, len(groups)))]})
	}
	return s
}

// site is one listening server and the settings we think it has.
type site struct {
	port int
	host string
	want rules.Settings
}

const tries = 24000

func needDocker(t *testing.T) *rand.Rand {
	t.Helper()
	if os.Getenv("CURVEFEW_DOCKER") == "" {
		t.Skip("set CURVEFEW_DOCKER=1 to compare with real servers")
	}
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	return rand.New(rand.NewSource(seed))
}

// TestRulesAgreeWithNGINX compares our reading of a config file with what nginx really does with it.
func TestRulesAgreeWithNGINX(t *testing.T) {
	r := needDocker(t)
	config, list := randomConfig(r, 40)
	parsed, err := nginx.Parse(config, nginx.KindFromName)
	if err != nil {
		t.Fatal(err)
	}
	var sites []site
	for i, p := range parsed {
		sites = append(sites, site{list[i/2], p.Name, p.Settings})
	}
	compare(t, r, rules.NGINX, config, list, sites)
}

// TestRenderedConfigBehavesTheSame runs the cleaned copy we put in the box instead of the original.
func TestRenderedConfigBehavesTheSame(t *testing.T) {
	r := needDocker(t)
	config, _ := randomConfig(r, 40)
	parsed, err := nginx.Parse(config, nginx.KindFromName)
	if err != nil {
		t.Fatal(err)
	}
	text, port := nginx.Render(parsed, 8100)
	var sites []site
	var list []int
	for i, p := range parsed {
		n := port[p.Listen[0]]
		if !slices.Contains(list, n) {
			list = append(list, n)
		}
		sites = append(sites, site{n, nginx.BoxName(i), p.Settings})
	}
	compare(t, r, rules.NGINX, text, list, sites)
}

func randomHAProxy(r *rand.Rand, n int) string {
	var b strings.Builder
	b.WriteString("global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n")
	for i := range n {
		fmt.Fprintf(&b, "frontend f%d\n  bind :%d ssl", i, 8100+i)
		for _, c := range pick(r, []string{[]string{rules.CertP256, rules.CertP384}[r.Intn(2)], rules.CertRSA3072}, 1) {
			b.WriteString(" crt /box/" + c + ".both.pem")
		}
		v := [][2]string{{"1.2", "1.3"}, {"1.3", "1.3"}, {"1.2", "1.2"}, {"1.0", "1.3"}}[r.Intn(4)]
		fmt.Fprintf(&b, " ssl-min-ver TLSv%s ssl-max-ver TLSv%s", v[0], v[1])
		if r.Intn(4) > 0 {
			b.WriteString(" ciphers " + []string{"HIGH:!aNULL:!MD5", "ECDHE+AESGCM:ECDHE+CHACHA20", "ALL:!aNULL:!eNULL:@SECLEVEL=0", "ECDHE-RSA-AES256-SHA:AES256-SHA:AES128-GCM-SHA256", "ECDSA+AES:AES128-GCM-SHA256"}[r.Intn(5)])
		}
		if r.Intn(3) > 0 {
			b.WriteString(" curves " + strings.Join(pick(r, []string{"X25519MLKEM768", "X25519", "P-256", "P-384", "SecP384r1MLKEM1024"}, 1), ":"))
		}
		if r.Intn(2) == 0 {
			b.WriteString(" prefer-client-ciphers")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestRulesAgreeWithHAProxy(t *testing.T) {
	r := needDocker(t)
	parsed, err := haproxy.Parse(randomHAProxy(r, 60), nginx.KindFromName)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := haproxy.Render(parsed, 8100)
	var sites []site
	var list []int
	for i, p := range parsed {
		list = append(list, 8100+i)
		sites = append(sites, site{8100 + i, certs.Host, p.Settings})
	}
	compare(t, r, rules.HAProxy, text, list, sites)
}

func randomEnvoy(r *rand.Rand, n int) string {
	var b strings.Builder
	b.WriteString("static_resources:\n  listeners:\n")
	for i := range n {
		fmt.Fprintf(&b, "  - name: l%d\n    address: { socket_address: { address: 0.0.0.0, port_value: %d } }\n    filter_chains:\n    - transport_socket:\n        name: tls\n        typed_config:\n          prefer_client_ciphers: %v\n          common_tls_context:\n            tls_params:\n", i, 8100+i, r.Intn(2) == 0)
		v := [][2]string{{"TLSv1_2", "TLSv1_3"}, {"TLSv1_3", "TLSv1_3"}, {"TLSv1_2", "TLSv1_2"}, {"TLSv1_0", "TLSv1_3"}}[r.Intn(4)]
		fmt.Fprintf(&b, "              tls_minimum_protocol_version: %s\n              tls_maximum_protocol_version: %s\n", v[0], v[1])
		if r.Intn(4) > 0 {
			fmt.Fprintf(&b, "              cipher_suites: [%s]\n", strings.Join(pick(r, []string{"ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-SHA", "AES128-GCM-SHA256", "AES256-SHA"}, 1), ", "))
		}
		if r.Intn(4) > 0 {
			fmt.Fprintf(&b, "              ecdh_curves: [%s]\n", strings.Join(pick(r, []string{"X25519MLKEM768", "X25519", "P-256", "P-384"}, 1), ", "))
		}
		b.WriteString("            tls_certificates:\n")
		for _, c := range pick(r, []string{[]string{rules.CertP256, rules.CertP384}[r.Intn(2)], rules.CertRSA3072}, 1) {
			fmt.Fprintf(&b, "            - certificate_chain: { filename: /etc/%s.pem }\n", c)
		}
	}
	return b.String()
}

func TestRulesAgreeWithEnvoy(t *testing.T) {
	r := needDocker(t)
	parsed, err := envoy.Parse(randomEnvoy(r, 60), nginx.KindFromName)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := envoy.Render(parsed, 8100)
	var sites []site
	var list []int
	for i, p := range parsed {
		list = append(list, 8100+i)
		sites = append(sites, site{8100 + i, certs.Host, p.Settings})
	}
	compare(t, r, rules.Envoy, text, list, sites)
}

func compare(t *testing.T, r *rand.Rand, family, config string, ports []int, sites []site) {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Minute)
	defer stop()
	s, err := Serve(ctx, family, "", config, ports)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	lab := clients.Lab()
	type job struct {
		c *hello.Shape
		s site
	}
	jobs := make(chan job, 64)
	var mu sync.Mutex
	var wg sync.WaitGroup
	ok, asked := 0, 0
	wrong, detail := map[string]int{}, map[string]int{}
	for range 32 {
		wg.Go(func() {
			for j := range jobs {
				want := rules.Predict(j.c, &j.s.want)
				conn, err := s.Dial(ctx, j.s.port)
				if err != nil {
					t.Error(err)
					continue
				}
				got, err := live.Ask(conn, j.c, j.s.host)
				if err != nil {
					t.Error(err)
					continue
				}
				mu.Lock()
				asked++
				if got.OK {
					ok++
				}
				if got.OK != want.OK {
					k := fmt.Sprintf("rules ok=%v why=%s version=%x cipher=%s cert=%s, server ok=%v version=%x cipher=%s", want.OK, want.Why, want.Version, names.SuiteName(want.Cipher), want.Cert, got.OK, got.Version, names.SuiteName(got.Cipher))
					if wrong[k]++; wrong[k] == 1 && len(wrong) < 9 {
						g, _ := j.c.Groups()
						sg, _ := j.c.Signatures()
						ks, _ := j.c.KeysSent()
						w := j.s.want
						t.Logf("%s\n   client v=%x ciphers=%x groups=%v sigs=%x keys=%v\n   site versions=%x groups=%v certs=%v level=%d order=%v", k, j.c.Versions(), j.c.Ciphers, g, sg, ks, w.Versions, w.Groups, w.Certs, w.SecLevel, w.ServerOrder)
					}
				} else if got.OK && (got.Version != want.Version || got.Retry != want.Retry || got.Group != want.Group || got.Cipher != want.Cipher && got.Version < names.TLS13) {
					k := fmt.Sprintf("version %x/%x retry %v/%v group %d/%d cipher %x/%x (rules/server) order=%v", want.Version, got.Version, want.Retry, got.Retry, want.Group, got.Group, want.Cipher, got.Cipher, j.s.want.ServerOrder)
					if detail[k]++; len(detail) < 7 && detail[k] == 1 {
						g, _ := j.c.Groups()
						ks, _ := j.c.KeysSent()
						t.Logf("detail: %s\n   client groups=%v keys=%v ciphers=%x; site groups=%v certs=%v", k, g, ks, j.c.Ciphers, j.s.want.Groups, j.s.want.Certs)
					}
				}
				mu.Unlock()
			}
		})
	}
	n := tries
	if testing.Short() {
		n = 1500
	}
	for i := range n {
		c := randomClient(r, lab[r.Intn(len(lab))].Shape)
		if i%6 == 0 {
			c = lab[r.Intn(len(lab))].Shape
		}
		jobs <- job{c, sites[r.Intn(len(sites))]}
	}
	close(jobs)
	wg.Wait()
	bad, off := 0, 0
	for _, n := range wrong {
		bad += n
	}
	for _, n := range detail {
		off += n
	}
	t.Logf("%d questions, accepted %d. Wrong verdicts: %d. Right verdict, wrong detail: %d", asked, ok, bad, off)
	if float64(bad) > 0.001*float64(asked) || float64(off) > 0.005*float64(asked) {
		t.Error("the rules disagree with the real server too often")
	}
}
