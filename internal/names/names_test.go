package names

import (
	"os"
	"strings"
	"testing"
)

// The expected lists were printed by OpenSSL 3.5's own "openssl ciphers" command.
func TestCiphersMatchOpenSSL(t *testing.T) {
	b, err := os.ReadFile("testdata/openssl35.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Split(line, "|")
		var want, got []string
		for _, n := range strings.Split(f[2], ":") {
			if !strings.HasPrefix(n, "TLS_") {
				want = append(want, n)
			}
		}
		for _, c := range Ciphers(f[0]).Suites {
			got = append(got, SuiteName(c))
		}
		if strings.Join(got, ":") != strings.Join(want, ":") {
			t.Errorf("%s\n got %d %v\nwant %d %v", f[0], len(got), got, len(want), want)
		}
	}
}

func TestNamesRoundTrip(t *testing.T) {
	for _, g := range groups {
		if c, ok := Group(g.name); !ok || c != g.code {
			t.Errorf("group %s", g.name)
		}
	}
	if c, _ := Group("0x11ec"); c != X25519MLKEM768 {
		t.Error("hex group")
	}
	if v, _ := Version("TLSv1.2"); v != TLS12 {
		t.Error("version")
	}
}
