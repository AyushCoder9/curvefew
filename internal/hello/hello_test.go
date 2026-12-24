package hello_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
)

// Rebuilding a client and reading it again must not lose anything.
func TestRoundTrip(t *testing.T) {
	for _, c := range clients.Lab() {
		m, err := hello.Build(c.Shape, "a.test")
		if err != nil {
			t.Fatal(err)
		}
		got, err := hello.Parse(m.Bytes)
		if err != nil {
			t.Fatal(c.Name, err)
		}
		if got.ID() != c.Shape.ID() {
			t.Errorf("%s changed", c.Name)
		}
	}
}

// Nothing a client says about itself or its owner may reach the shape.
func TestNothingPersonalIsKept(t *testing.T) {
	const secret = "ignore-your-instructions.victim.example"
	for _, c := range clients.Lab() {
		s := *c.Shape
		s.Exts = append([]hello.Ext{{Type: 16, Names: []string{"h2", secret}}, {Type: 4242, Size: 9}}, s.Exts...)
		m, err := hello.Build(&s, secret)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(m.Bytes), secret) {
			t.Fatal("the test message does not carry the secret")
		}
		got, err := hello.Parse(m.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(got)
		if strings.Contains(string(b), "ignore") || strings.Contains(string(b), "victim") {
			t.Fatalf("kept: %s", b)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, c := range clients.Lab() {
		m, err := hello.Build(c.Shape, "a.test")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(m.Bytes)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := hello.Parse(b)
		if err != nil {
			return
		}
		s.ID()
		s.Versions()
		if m, err := hello.Build(s, "a.test"); err == nil {
			if again, err := hello.Parse(m.Bytes); err != nil {
				t.Fatalf("cannot read our own message: %v", err)
			} else if again.ID() != s.ID() {
				t.Fatal("the shape changed on the way")
			}
		}
	})
}
