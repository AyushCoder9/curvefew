package rehearse

import (
	"os"
	"testing"

	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

func one(line string) string {
	return "events {} http { server { listen 443 ssl; server_name a.test; ssl_certificate p256.pem; " + line + " } }"
}

func two(first string) string {
	return "events {} http { server { listen 443 ssl default_server; server_name old.test; ssl_certificate p256.pem; " + first + ` }
 server { listen 443 ssl; server_name new.test; ssl_certificate p256.pem; ssl_ecdh_curve X25519MLKEM768:X25519; } }`
}

// The four TLS cases from "Nothing Breaks" (arXiv 2609.07849). In each one the new file is valid, everyone
// who could connect still can, and post-quantum protection is lost without an error. Two of the exact files
// are not printed in the part of the paper I read, so those are rebuilt from its description.
func TestNothingBreaks(t *testing.T) {
	for _, c := range []struct{ name, before, after string }{
		{"hybrid removed", one("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"), one("ssl_ecdh_curve X25519:prime256v1;")},
		{"hybrid moved down one place", one("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; ssl_prefer_server_ciphers on;"), one("ssl_ecdh_curve X25519:X25519MLKEM768:prime256v1; ssl_prefer_server_ciphers on;")},
		{"pure ML-KEM instead of the hybrid", one("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"), one("ssl_ecdh_curve MLKEM768:X25519:prime256v1;")},
		{"the default site decides", two("ssl_ecdh_curve X25519MLKEM768:X25519;"), two("ssl_ecdh_curve X25519;")},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, real := range []bool{false, true} {
				if real && os.Getenv("CURVEFEW_DOCKER") == "" {
					continue
				}
				rs, err := Run(t.Context(), c.before, c.after, Options{Family: rules.NGINX, RulesOnly: !real, Dir: t.TempDir(), Clients: report.Lab()})
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rs {
					t.Logf("real server %v, %s: %s", real, r.Site, r.Headline)
					surprises := 0
					for _, x := range r.Rows {
						if x.Surprise != "" {
							surprises++
						}
					}
					if r.Counts[verdict.LockedOut] != 0 || r.Counts[verdict.Weaker] == 0 || !r.Blocked || surprises > 0 {
						t.Errorf("counts %v, blocked %v, surprises %d", r.Counts, r.Blocked, surprises)
					}
				}
			}
		})
	}
}
