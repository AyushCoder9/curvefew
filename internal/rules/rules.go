// Package rules predicts what a TLS server answers, without a network or keys.
//
// It is fast enough to try thousands of settings while someone drags a slider. It is not the last word:
// the box package asks the real server, and a nightly test compares the two on random input.
package rules

import (
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
)

// Certificate kinds.
const (
	CertP256    = "p256"
	CertP384    = "p384"
	CertRSA2048 = "rsa2048"
	CertRSA3072 = "rsa3072"
	CertRSA4096 = "rsa4096"
	CertMLDSA65 = "mldsa65"
)

// CertKinds lists every kind we understand, weakest first.
var CertKinds = []string{CertRSA2048, CertP256, CertRSA3072, CertRSA4096, CertP384, CertMLDSA65}

// Server families whose decisions differ.
const (
	NGINX   = "nginx" // OpenSSL underneath
	HAProxy = "haproxy"
	Envoy   = "envoy" // BoringSSL
	Go      = "go"
	Caddy   = "caddy" // decides like Go
	SSH     = "ssh"   // OpenSSH, handled by the ssh package
	AWS     = "aws"   // load balancers, predicted from their published policies
)

// Settings is everything about a server that decides whether a client gets in.
type Settings struct {
	Family      string   `json:"family"`
	Versions    []uint16 `json:"versions"`
	Certs       []string `json:"certs"`
	Groups      []uint16 `json:"groups"`
	Tiers       []int    `json:"tiers,omitempty"` // sizes of OpenSSL 3.5's built-in preference tiers. Empty for a list someone wrote
	Ciphers     []uint16 `json:"ciphers"`         // TLS 1.2 and older
	Ciphers13   []uint16 `json:"ciphers13"`       // TLS 1.3
	ServerOrder bool     `json:"serverOrder"`
	SecLevel    int      `json:"secLevel"`
	DH          bool     `json:"dh"`             // has its own Diffie-Hellman parameters
	Dead        bool     `json:"dead,omitempty"` // the port's default site has no usable TLS version, so nothing on it works
}

func (s Settings) Clone() Settings {
	s.Versions = slices.Clone(s.Versions)
	s.Certs = slices.Clone(s.Certs)
	s.Groups = slices.Clone(s.Groups)
	s.Tiers = slices.Clone(s.Tiers)
	s.Ciphers = slices.Clone(s.Ciphers)
	s.Ciphers13 = slices.Clone(s.Ciphers13)
	return s
}

// SetGroups replaces the key exchange list, as if someone had written it in the config.
func (s *Settings) SetGroups(g []uint16) { s.Groups, s.Tiers = g, nil }

// Usable lists the versions that can really be negotiated. OpenSSL 3 switches TLS 1.0 and 1.1 off
// above security level 0, whatever the config says.
func (s *Settings) Usable() []uint16 {
	var out []uint16
	for _, v := range s.Versions {
		if v >= names.TLS12 || s.Family == Go || s.SecLevel == 0 {
			out = append(out, v)
		}
	}
	return out
}

// Default13 are the TLS 1.3 suites every server enables.
var Default13 = []uint16{0x1302, 0x1303, 0x1301}

// Why a client was refused.
type Why string

const (
	WhyVersion     Why = "version"
	WhyCipher      Why = "cipher"
	WhyGroup       Why = "group"
	WhyCertificate Why = "certificate" // cannot check the signature
	WhyCurve       Why = "curve"       // TLS 1.2 client did not list the certificate's curve
	WhyMissing     Why = "missing"     // a TLS 1.3 message without a required part
	WhyRefused     Why = "refused"     // the real server said no without a reason we can name
)

// Outcome is what one client receives from one server.
type Outcome struct {
	OK      bool   `json:"ok"`
	Retry   bool   `json:"retry,omitempty"` // needed an extra round trip
	Why     Why    `json:"why,omitempty"`
	Version uint16 `json:"version,omitempty"`
	Cipher  uint16 `json:"cipher,omitempty"`
	Group   uint16 `json:"group,omitempty"`
	Cert    string `json:"cert,omitempty"`

	// For SSH, which uses names and not numbers.
	Kex     string `json:"kex,omitempty"`
	HostKey string `json:"hostKey,omitempty"`
	Enc     string `json:"enc,omitempty"`
	MAC     string `json:"mac,omitempty"`
}

func has(list []uint16, v uint16) bool { return slices.Contains(list, v) }
func any_(list []uint16, vs ...uint16) bool {
	return slices.ContainsFunc(vs, func(v uint16) bool { return has(list, v) })
}

func isEC(cert string) bool { return cert == CertP256 || cert == CertP384 }
func isRSA(cert string) bool {
	return cert == CertRSA2048 || cert == CertRSA3072 || cert == CertRSA4096
}

func curveOf(cert string) uint16 {
	if cert == CertP384 {
		return names.P384
	}
	return names.P256
}

func classical(g uint16) bool {
	return g == names.X25519 || g == names.P256 || g == names.P384 || g == names.P521 || g == names.X448
}

// Predict says what the server would answer.
func Predict(c *hello.Shape, s *Settings) Outcome {
	if s.Family == Caddy {
		one := *s
		one.Family = Go
		s = &one
	}
	if s.Family == HAProxy {
		one := *s
		if len(s.Certs) > 1 {
			one.Certs = []string{haproxyCert(c, s)}
		}
		if s.ServerOrder && len(c.Ciphers) > 0 && chacha(c.Ciphers[0]) { // phones put it first because they lack AES hardware
			one.Ciphers, one.Ciphers13 = chachaFirst(s.Ciphers), chachaFirst(s.Ciphers13)
		}
		s = &one
	}
	version := uint16(0)
	if !s.Dead {
		version = first(c.Versions(), s.Usable()) // the newest version both have, chosen first and never revisited
	}
	switch {
	case version == 0:
		return Outcome{Why: WhyVersion}
	case s.Family == Envoy:
		return predictBoring(c, s, version)
	case version == names.TLS13:
		return predict13(c, s)
	case s.Family == Go:
		return predictGo12(c, s, version)
	}
	return predict12(c, s, version)
}

func chacha(code uint16) bool {
	x, _ := names.SuiteOf(code)
	return strings.HasPrefix(x.Enc, "CHACHA20")
}

func chachaFirst(list []uint16) []uint16 {
	out := slices.Clone(list)
	slices.SortStableFunc(out, func(a, b uint16) int {
		switch {
		case chacha(a) && !chacha(b):
			return -1
		case chacha(b) && !chacha(a):
			return 1
		}
		return 0
	})
	return out
}

// haproxyCert follows HAProxy, which picks one certificate from the ClientHello before the handshake
// starts: ECDSA if the client lists it, then RSA, then whichever comes first.
func haproxyCert(c *hello.Shape, s *Settings) string {
	certs := s.Certs
	sigs, listed := c.Signatures()
	ecdsa, rsa := false, !listed
	for _, s := range sigs {
		switch {
		case s&0xff == 3:
			ecdsa = true
		case s&0xff == 1, s >= 0x0804 && s <= 0x0806:
			rsa = true
		}
	}
	if ecdsa {
		ecdsa = slices.ContainsFunc(c.Ciphers, func(code uint16) bool {
			x, ok := names.SuiteOf(code)
			return ok && (x.Auth == "ECDSA" && has(s.Ciphers, code) || x.Auth == "any" && has(s.Versions, names.TLS13))
		})
	}
	if i := slices.IndexFunc(certs, isEC); ecdsa && i >= 0 {
		return certs[i]
	}
	if i := slices.IndexFunc(certs, isRSA); rsa && i >= 0 {
		return certs[i]
	}
	return certs[0]
}

func predict13(c *hello.Shape, s *Settings) Outcome {
	out := Outcome{Version: names.TLS13}
	no := func(w Why) Outcome { out.Why = w; return out }
	switch {
	case s.Family == Go && goWantsChacha(c.Ciphers):
		out.Cipher = first([]uint16{0x1303, 0x1301, 0x1302}, c.Ciphers)
	case s.Family == Go:
		out.Cipher = first([]uint16{0x1301, 0x1302, 0x1303}, c.Ciphers)
	case s.ServerOrder:
		out.Cipher = first(s.Ciphers13, c.Ciphers)
	default:
		out.Cipher = first(c.Ciphers, s.Ciphers13)
	}
	if out.Cipher == 0 {
		return no(WhyCipher)
	}
	groups, a := c.Groups()
	sent, b := c.KeysSent()
	sigs, d := c.Signatures()
	if !a || !b || !d {
		return no(WhyMissing)
	}
	pick, retry := s.exchange13(groups, sent)
	if pick == 0 {
		return no(WhyGroup)
	}
	for _, cert := range s.Certs {
		if signs13(cert, sigs) && (s.Family == Go || chainOK(cert, c)) {
			out.OK, out.Group, out.Cert, out.Retry = true, pick, cert, retry
			return out
		}
	}
	return no(WhyCertificate)
}

// exchange13 picks the TLS 1.3 key exchange, and says whether the client must try again with a new key.
func (s *Settings) exchange13(offered, sent []uint16) (group uint16, retry bool) {
	if s.Family == Go {
		var common []uint16
		for _, g := range s.Groups {
			if has(offered, g) {
				common = append(common, g)
			}
		}
		if i := slices.IndexFunc(common, names.PostQuantum); i >= 0 && !names.PostQuantum(first(common, sent)) {
			common = common[i : i+1] // Go asks again to reach a post-quantum group
		}
		if g := first(common, sent); g != 0 {
			return g, false
		}
		return first(common, offered), true
	}
	tiers := s.Tiers
	if len(tiers) == 0 {
		tiers = []int{len(s.Groups)}
	}
	rest := s.Groups
	for _, n := range tiers {
		tier := rest[:min(n, len(rest))]
		rest = rest[len(tier):]
		if g := s.prefer(sent, tier); g != 0 {
			return g, false
		}
		if g := s.prefer(offered, tier); g != 0 {
			return g, true
		}
	}
	return 0, false
}

// prefer picks a common group by the client's order, or by ours when the config says so.
func (s *Settings) prefer(client, ours []uint16) uint16 {
	if s.ServerOrder {
		return first(ours, client)
	}
	return first(client, ours)
}

func first(order, other []uint16) uint16 {
	for _, v := range order {
		if has(other, v) {
			return v
		}
	}
	return 0
}

// chainOK checks the client's separate list for signatures inside certificates, which OpenSSL enforces.
// It assumes the certificate was signed with a key of its own kind.
func chainOK(cert string, c *hello.Shape) bool {
	list, said := c.CertSignatures()
	if !said {
		return true
	}
	switch cert {
	case CertP256:
		return has(list, 0x0403)
	case CertP384:
		return has(list, 0x0503)
	case CertMLDSA65:
		return has(list, 0x0905)
	}
	return has(list, 0x0401)
}

func signs13(cert string, sigs []uint16) bool {
	switch cert {
	case CertP256:
		return has(sigs, 0x0403)
	case CertP384:
		return has(sigs, 0x0503)
	case CertMLDSA65:
		return has(sigs, 0x0905)
	}
	return any_(sigs, 0x0804, 0x0805, 0x0806)
}

func signs12(cert string, sigs []uint16, listed bool, level int) bool {
	if !listed { // the old default is SHA-1
		return level == 0
	}
	if isEC(cert) {
		return any_(sigs, 0x0403, 0x0503, 0x0603, 0x0303) || level == 0 && has(sigs, 0x0203)
	}
	return any_(sigs, 0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0806, 0x0301) || level == 0 && has(sigs, 0x0201)
}

func predict12(c *hello.Shape, s *Settings, version uint16) Outcome {
	out := Outcome{Version: version}
	order, other := c.Ciphers, s.Ciphers
	if s.ServerOrder {
		order, other = other, order
	}
	groups, listed := c.Groups()
	sigs, hasSigs := c.Signatures()
	ours := slices.DeleteFunc(slices.Clone(s.Groups), func(g uint16) bool { return !classical(g) })
	group := s.prefer(groups, ours)
	why := WhyCipher
	for _, code := range order {
		if !has(other, code) {
			continue
		}
		suite, known := names.SuiteOf(code)
		if !known || !suite.WorksAt(version) {
			continue
		}
		if suite.Kx == "DHE" && !s.DH || suite.Kx != "ECDHE" && suite.Kx != "RSA" && suite.Kx != "DHE" {
			continue
		}
		for _, cert := range s.Certs {
			if suite.Auth == "ECDSA" && !isEC(cert) || suite.Auth == "RSA" && !isRSA(cert) || suite.Auth != "ECDSA" && suite.Auth != "RSA" {
				continue
			}
			switch {
			case suite.Kx == "ECDHE" && group == 0:
				why = worse(why, WhyGroup)
				continue
			case isEC(cert) && listed && !has(groups, curveOf(cert)):
				why = worse(why, WhyCurve)
				continue
			case version == names.TLS12 && signs12(cert, sigs, hasSigs, s.SecLevel) && !chainOK(cert, c):
				out.Why = WhyCertificate
				return out
			case version == names.TLS12 && !signs12(cert, sigs, hasSigs, s.SecLevel):
				why = worse(why, WhyCertificate)
				if isRSA(cert) {
					// OpenSSL skips an ECDSA certificate the client cannot check, but settles on an RSA
					// cipher first and does not go back.
					out.Why = WhyCertificate
					return out
				}
				continue
			}
			out.OK, out.Cipher, out.Cert = true, code, cert
			if suite.Kx == "ECDHE" {
				out.Group = group
			}
			return out
		}
	}
	out.Why = why
	return out
}

// predictGo12 follows crypto/tls, which chooses the certificate before the cipher.
func predictGo12(c *hello.Shape, s *Settings, version uint16) Outcome {
	out := Outcome{Version: version}
	groups, _ := c.Groups()
	sigs, hasSigs := c.Signatures()
	group := first(groups, slices.DeleteFunc(slices.Clone(s.Groups), func(g uint16) bool { return !classical(g) }))
	usable := func(cert string, code uint16) bool {
		x, ok := names.SuiteOf(code)
		if !ok || !x.WorksAt(version) || !has(c.Ciphers, code) {
			return false
		}
		return x.Kx == "ECDHE" && group != 0 && (x.Auth == "ECDSA" && isEC(cert) || x.Auth == "RSA" && isRSA(cert)) || x.Kx == "RSA" && isRSA(cert)
	}
	fits := func(cert string) bool {
		if cert == CertMLDSA65 {
			return false
		}
		signs := signs12(cert, sigs, hasSigs, 2)
		return slices.ContainsFunc(s.Ciphers, func(code uint16) bool {
			x, _ := names.SuiteOf(code)
			return usable(cert, code) && (x.Kx == "RSA" || signs && (!isEC(cert) || has(groups, curveOf(cert)) && has(s.Groups, curveOf(cert))))
		})
	}
	cert := s.Certs[0]
	if i := slices.IndexFunc(s.Certs, fits); i >= 0 && len(s.Certs) > 1 {
		cert = s.Certs[i]
	}
	out.Why = WhyCipher
	order := goPreference
	if goWantsChacha(c.Ciphers) {
		order = chachaFirst(order)
	}
	for _, code := range order {
		if !has(s.Ciphers, code) || !usable(cert, code) {
			continue
		}
		x, _ := names.SuiteOf(code)
		if x.Kx == "ECDHE" && !signs12(cert, sigs, hasSigs, 2) {
			out.Why = WhyCertificate
			return out
		}
		out.OK, out.Why, out.Cipher, out.Cert = true, "", code, cert
		if x.Kx == "ECDHE" {
			out.Group = group
		}
		return out
	}
	return out
}

// goWantsChacha follows crypto/tls, which puts ChaCha20 first unless the first suite it knows in the client's
// list is AES-GCM. It takes that as a sign of a processor that is slow at AES.
func goWantsChacha(client []uint16) bool {
	for _, code := range client {
		if has(goPreference, code) || code>>8 == 0x13 || code == 0xC012 || code == 0x000A {
			return !any_([]uint16{0xC02F, 0xC030, 0xC02B, 0xC02C, 0x1301, 0x1302}, code)
		}
	}
	return true
}

var goPreference = []uint16{0xC02F, 0xC02B, 0xC030, 0xC02C, 0xCCA8, 0xCCA9, 0xC009, 0xC013, 0xC00A, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035, 0xC023, 0xC027, 0x003C}

// worse keeps the reason that got furthest, which is the most useful one to show.
func worse(a, b Why) Why {
	rank := map[Why]int{WhyCipher: 0, WhyGroup: 1, WhyCertificate: 2, WhyCurve: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}
