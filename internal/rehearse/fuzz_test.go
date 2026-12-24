package rehearse

import (
	"testing"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

// Whatever is in a config file, reading it must not crash, and what comes out must be usable.
func FuzzConfig(f *testing.F) {
	for i, s := range []string{
		"http { include a; server { listen 443 ssl; server_name a; ssl_certificate p256.pem; ssl_ecdh_curve X25519/P-256; } }",
		"global\n  ssl-default-bind-options no-tlsv12\nfrontend f\n  bind :443 ssl crt p256.pem curves X25519",
		"static_resources:\n  listeners:\n  - filter_chains:\n    - transport_socket:\n        typed_config:\n          common_tls_context:\n            tls_certificates:\n            - certificate_chain: { filename: p256.pem }",
		"(s) {\n tls p256.pem k {\n  protocols tls1.3\n }\n}\na.test {\n import s\n}",
		"Include x\nKexAlgorithms -mlkem*\nMatch all\n",
		`ssl_policy = "ELBSecurityPolicy-2016-08"`,
	} {
		f.Add(s, uint8(i))
	}
	c := clients.Starters()[0].Shape
	f.Fuzz(func(t *testing.T, text string, which uint8) {
		again := func(string) ([]nginx.File, error) { return []nginx.File{{Name: "x", Text: text}}, nil } // it includes itself
		o := Options{Family: Families[int(which)%len(Families)], After: again, Certs: map[string]string{}}
		if o.Family == rules.SSH {
			if s, err := ssh.Read(text, "", again); err == nil {
				ssh.Predict(ssh.Programs()[0].Shape, s)
			}
			return
		}
		sites, err := o.Parse(text)
		if err != nil {
			return
		}
		for _, s := range sites {
			if len(s.Listen) == 0 || len(s.Settings.Certs) == 0 {
				t.Fatalf("%+v", s)
			}
			rules.Predict((*hello.Shape)(c), &s.Settings)
		}
	})
}
