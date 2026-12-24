package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/proof"
)

func TestAudit(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Chdir(dir)
	write := func(name, text string) {
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const old = "server { listen 443 ssl; server_name pay.test; ssl_certificate p256.pem; ssl_protocols TLSv1.2 TLSv1.3; }"
	write("nginx.conf", old)
	write("new.conf", strings.Replace(old, "TLSv1.2 ", "", 1))
	write("sshd_config", "KexAlgorithms +diffie-hellman-group14-sha1\n")
	write("curvefew.yml", "configs: [{path: nginx.conf}]\nexceptions: [{client: '<script>x</script>', allow: weaker, until: 2027-03-01, why: later}]\n")
	if err := os.Mkdir("records", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cmdRehearse(t.Context(), []string{"--rules-only", "--sign", "records/one.json", "nginx.conf", "new.conf"}); err != errFound {
		t.Fatal(err)
	}
	if err := cmdAudit(t.Context(), []string{"nginx.conf", "sshd_config", "--records", "records", "-o", "a.zip"}); err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader("a.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	got := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		r.Close()
		got[f.Name] = string(b)
	}
	page := got["report.html"]
	for _, want := range []string{"pay.test", "Relies on SHA-1", "would be locked out", "diffie-hellman-group14-sha1", "To fill in"} {
		if !strings.Contains(page, want) {
			t.Errorf("the report does not mention %q", want)
		}
	}
	if strings.Contains(page, "<script>") {
		t.Error("text from curvefew.yml got into the page as code")
	}
	for name, text := range got {
		if !strings.HasPrefix(name, "SHA256SUMS") && !strings.Contains(got["SHA256SUMS"], proof.Digest([]byte(text))+"  "+name) {
			t.Errorf("%s is not covered", name)
		}
	}
	write("s.json", got["SHA256SUMS.signed.json"])
	write("SHA256SUMS", got["SHA256SUMS"])
	if err := cmdVerify(t.Context(), []string{"s.json", "--settings", "SHA256SUMS"}); err != nil {
		t.Error(err)
	}
	// A record that was changed must stop the pack.
	b, _ := os.ReadFile(filepath.Join("records", "one.json"))
	write(filepath.Join("records", "one.json"), strings.Replace(string(b), `"payload": "e`, `"payload": "f`, 1))
	if err := cmdAudit(t.Context(), []string{"nginx.conf", "--records", "records"}); err == nil {
		t.Error("a changed record was accepted")
	}
}

func TestLiveResultsBelongToOneConfig(t *testing.T) {
	file := filepath.Join(t.TempDir(), "live.json")
	if err := saveLive(file, "one", time.Now(), map[string]int{"A": 2}, nil); err != nil {
		t.Fatal(err)
	}
	if r, err := openLive(file, "one"); err != nil || r.Passed["A"] != 2 {
		t.Error(r, err)
	}
	if _, err := openLive(file, "two"); err == nil {
		t.Error("results of another config were accepted")
	}
}
