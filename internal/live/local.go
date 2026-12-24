package live

import (
	"crypto/tls"
	"slices"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

// GoServer turns settings into a real crypto/tls server. It runs anywhere Go does, including inside a
// browser tab. Where the settings ask for something Go cannot do, it is left out.
func GoServer(s rules.Settings, certs []tls.Certificate) *tls.Config {
	c := &tls.Config{SessionTicketsDisabled: true, Certificates: certs, MinVersion: names.TLS13 + 1, MaxVersion: 0}
	for _, v := range s.Versions {
		c.MinVersion, c.MaxVersion = min(c.MinVersion, v), max(c.MaxVersion, v)
	}
	for _, g := range s.Groups {
		switch g {
		case names.X25519, names.P256, names.P384, names.P521, names.X25519MLKEM768, names.P256MLKEM768, names.P384MLKEM1024:
			c.CurvePreferences = append(c.CurvePreferences, tls.CurveID(g))
		}
	}
	c.CipherSuites = []uint16{} // an empty list, not the default one
	for _, id := range s.Ciphers {
		if goSuite[id] {
			c.CipherSuites = append(c.CipherSuites, id)
		}
	}
	return c
}

var goSuite = func() map[uint16]bool {
	m := map[uint16]bool{}
	for _, l := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range l {
			m[s.ID] = true
		}
	}
	return m
}()

var goOrder = []uint16{names.X25519MLKEM768, names.P256MLKEM768, names.P384MLKEM1024, names.P384, names.P521, names.X25519, names.P256} // Go 1.27 ranks 256-bit curves last

// GoSettings narrows settings to what GoServer will really run, so rules can predict it.
func GoSettings(s rules.Settings) rules.Settings {
	s = s.Clone()
	s.Family = rules.Go
	c := GoServer(s, nil)
	s.Groups, s.Tiers, s.Ciphers = nil, nil, append([]uint16{}, c.CipherSuites...)
	for _, g := range goOrder { // Go ignores the order in the config and uses its own
		if slices.Contains(c.CurvePreferences, tls.CurveID(g)) {
			s.Groups = append(s.Groups, g)
		}
	}
	return s
}

// AskGo runs one handshake against a Go server in memory.
func AskGo(c *tls.Config, s *hello.Shape, host string) (rules.Outcome, error) {
	client, server := memPipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := tls.Server(server, c)
		_ = t.Handshake() // it always fails: we stop after the server's decision
		server.Close()
	}()
	out, err := Ask(client, s, host)
	<-done
	return out, err
}
