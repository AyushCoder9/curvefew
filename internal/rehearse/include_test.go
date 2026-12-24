package rehearse

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestIncludedFiles(t *testing.T) {
	dir := tree(t, map[string]string{"conf.d/a.conf": "server { listen 443 ssl; server_name a.test; include tls.conf; }", "tls.conf": "ssl_certificate p384.pem;\nssl_protocols TLSv1.3;"})
	o := Options{Family: rules.NGINX, Dir: dir, After: From(dir)}
	sites, err := o.Parse("http {\n include /etc/nginx/mime.types;\n include /etc/nginx/conf.d/*.conf;\n}")
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 || len(sites[0].Settings.Versions) != 1 || sites[0].Settings.Versions[0] != names.TLS13 || sites[0].Line != 3 {
		t.Errorf("%+v", sites)
	}
	caddy := Options{Family: rules.Caddy, Dir: dir}
	sites, err = caddy.Parse("(tls13) {\n tls /etc/p384.pem /etc/k {\n  protocols tls1.3\n }\n}\na.test {\n import tls13\n}\nhttp://b.test {\n}\n")
	if err != nil || len(sites) != 1 || sites[0].Name != "a.test" || sites[0].Settings.Certs[0] != rules.CertP384 || len(sites[0].Settings.Versions) != 1 {
		t.Errorf("%+v %v", sites, err)
	}
}

// A config in a pull request must not make Curvefew read files outside its own folder.
func TestIncludeStaysInside(t *testing.T) {
	outside := tree(t, map[string]string{"secret.conf": "KexAlgorithms curve25519-sha256"})
	dir := tree(t, map[string]string{"x": ""})
	if err := os.Symlink(filepath.Join(outside, "secret.conf"), filepath.Join(dir, "link.conf")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(outside, "*.conf"), "../*/secret.conf", "../../etc/passwd", "link.conf", "/etc/passwd"} {
		if files, err := From(dir)(p); err != nil || len(files) > 0 {
			t.Errorf("%s gave %v, %v", p, files, err)
		}
	}
}

func TestSSHAgainstTheRealServer(t *testing.T) {
	if os.Getenv("CURVEFEW_DOCKER") == "" {
		t.Skip("set CURVEFEW_DOCKER=1 to ask a real server")
	}
	rs, err := Run(t.Context(), "", "KexAlgorithms -mlkem*,sntrup*\nHostKey /etc/ssh/ssh_host_rsa_key\n", Options{Family: rules.SSH, SSH: report.SSHLab()})
	if err != nil {
		t.Fatal(err)
	}
	if r := rs[0]; !r.Blocked || r.Counts[verdict.Weaker] == 0 {
		t.Errorf("%+v", r.Counts)
	}
	for _, x := range rs[0].Rows {
		if x.Evidence != report.Rehearsed || x.Surprise != "" {
			t.Errorf("%s: %s %s", x.Name, x.Evidence, x.Surprise)
		}
	}
}
