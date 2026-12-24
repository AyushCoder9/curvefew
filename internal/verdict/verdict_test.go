package verdict

import (
	"testing"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

func settings(t *testing.T, lines string) rules.Settings {
	t.Helper()
	s, err := nginx.Parse("server { listen 443 ssl; server_name a; "+lines+" }", nginx.KindFromName)
	if err != nil {
		t.Fatal(err)
	}
	return s[0].Settings
}

func judge(t *testing.T, before, after string) []Result {
	b, a := settings(t, before), settings(t, after)
	var out []Result
	for _, c := range clients.Starters() {
		out = append(out, Judge(rules.Predict(c.Shape, &b), rules.Predict(c.Shape, &a)))
	}
	return out
}

func count(rs []Result, k Kind) (n int) {
	for _, r := range rs {
		if r.Kind == k {
			n++
		}
	}
	return n
}

const good = "ssl_certificate /c/p384.pem; ssl_certificate /c/rsa3072.pem; ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;"

// The one-word change from the plan. Real nginx gave the same numbers: 26 connect, 10 lose post-quantum.
func TestQuietLoss(t *testing.T) {
	rs := judge(t, good, "ssl_certificate /c/p384.pem; ssl_certificate /c/rsa3072.pem; ssl_ecdh_curve X25519:secp384r1;")
	if count(rs, LockedOut) != 0 || count(rs, Weaker) != 10 {
		t.Fatalf("locked out %d, weaker %d", count(rs, LockedOut), count(rs, Weaker))
	}
	if got := Headline(rs); got != "Nobody is locked out, but 10 programs would quietly lose post-quantum protection." {
		t.Error(got)
	}
}

func TestPostQuantumOnly(t *testing.T) {
	rs := judge(t, good, "ssl_certificate /c/p384.pem; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;")
	if count(rs, LockedOut) != 16 {
		t.Fatalf("locked out %d, want 16 as real nginx showed", count(rs, LockedOut))
	}
}

func TestFixAlwaysWorks(t *testing.T) {
	after := settings(t, "ssl_certificate /c/mldsa65.pem; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;")
	for _, c := range clients.Lab() {
		if rules.Predict(c.Shape, &after).OK {
			continue
		}
		if f := Fix(c.Shape, after); len(f) == 0 {
			t.Errorf("%s: no fix found", c.Name)
		}
	}
}

func TestStrictestLosesNobody(t *testing.T) {
	var shapes []*hello.Shape
	for _, c := range clients.Starters() {
		shapes = append(shapes, c.Shape)
	}
	s := settings(t, "ssl_certificate /c/p384.pem; ssl_certificate /c/rsa3072.pem; ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; ssl_ciphers ALL:!aNULL:!eNULL:@SECLEVEL=0;")
	got := Strictest(shapes, s, 0)
	if got.Lost != 0 || len(got.Settings.Versions) != 2 || len(got.Settings.Ciphers) > 12 {
		t.Fatalf("%+v", got)
	}
	for _, c := range shapes {
		if r := Judge(rules.Predict(c, &s), rules.Predict(c, &got.Settings)); r.Kind == LockedOut || r.Kind == Weaker {
			t.Errorf("%+v", r)
		}
	}
	t.Logf("tried %d, kept versions %x groups %v ciphers %d", got.Tried, got.Settings.Versions, got.Settings.Groups, len(got.Settings.Ciphers))
}
