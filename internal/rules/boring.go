package rules

import (
	"slices"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
)

// envoyCert follows Envoy, which picks a certificate from the ClientHello before BoringSSL starts:
// ECDSA if the client can check that curve, then RSA, then whichever comes first.
func envoyCert(c *hello.Shape, s *Settings, version uint16) string {
	var curves []uint16
	if version == names.TLS13 {
		sigs, _ := c.Signatures()
		for _, x := range [][2]uint16{{0x0403, names.P256}, {0x0503, names.P384}, {0x0603, names.P521}} {
			if has(sigs, x[0]) {
				curves = append(curves, x[1])
			}
		}
	} else if slices.ContainsFunc(c.Ciphers, func(code uint16) bool {
		x, _ := names.SuiteOf(code)
		return x.Auth == "ECDSA" && has(s.Ciphers, code) && x.WorksAt(version)
	}) {
		curves, _ = c.Groups()
	}
	for _, k := range s.Certs {
		if isEC(k) && has(curves, curveOf(k)) {
			return k
		}
	}
	if i := slices.IndexFunc(s.Certs, isRSA); i >= 0 {
		return s.Certs[i]
	}
	return s.Certs[0]
}

// predictBoring covers Envoy 1.40, whose TLS library is BoringSSL.
func predictBoring(c *hello.Shape, s *Settings, version uint16) Outcome {
	out := Outcome{Version: version}
	no := func(w Why) Outcome { out.Why = w; return out }
	cert := envoyCert(c, s, version)
	groups, listed := c.Groups()
	sigs, hasSigs := c.Signatures()

	if version == names.TLS13 {
		if out.Cipher = first(s.Ciphers13, c.Ciphers); out.Cipher == 0 {
			return no(WhyCipher)
		}
		sent, a := c.KeysSent()
		if !a || !listed || !hasSigs {
			return no(WhyMissing)
		}
		out.Group = s.prefer(groups, s.Groups) // the favourite wins even when that costs another round trip
		if out.Group == 0 {
			return no(WhyGroup)
		}
		if !signs13(cert, sigs) {
			out.Group = 0
			return no(WhyCertificate)
		}
		out.OK, out.Cert, out.Retry = true, cert, !has(sent, out.Group)
		return out
	}

	group := s.prefer(groups, slices.DeleteFunc(slices.Clone(s.Groups), func(g uint16) bool { return !classical(g) }))
	order, other := c.Ciphers, s.Ciphers
	if s.ServerOrder {
		order, other = other, order
	}
	why := WhyCipher
	for _, code := range order {
		x, ok := names.SuiteOf(code)
		if !ok || !has(other, code) || !x.WorksAt(version) {
			continue
		}
		if x.Auth == "ECDSA" && !isEC(cert) || x.Auth == "RSA" && !isRSA(cert) {
			continue
		}
		if isEC(cert) && listed && !has(groups, curveOf(cert)) {
			why = worse(why, WhyCurve)
			continue
		}
		if x.Kx == "ECDHE" {
			if group == 0 {
				why = worse(why, WhyGroup)
				continue
			}
			if version == names.TLS12 && !signs12(cert, sigs, hasSigs, 0) {
				why = worse(why, WhyCertificate)
				continue
			}
			out.Group = group
		}
		out.OK, out.Cipher, out.Cert = true, code, cert
		return out
	}
	return no(why)
}
