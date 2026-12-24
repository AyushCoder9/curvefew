package hello

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"

	"github.com/AyushCoder9/curvefew/internal/names"
)

// Message is a freshly built ClientHello, ready to send.
type Message struct {
	Bytes   []byte
	random  []byte
	session []byte
}

func be16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }
func vec8(b []byte) []byte {
	return append([]byte{byte(len(b))}, b...)
}
func vec16(b []byte) []byte { return append(be16(len(b)), b...) }
func pack(v []uint16) []byte {
	out := make([]byte, 0, 2*len(v))
	for _, x := range v {
		out = append(out, byte(x>>8), byte(x))
	}
	return out
}

// Build makes a new message from a shape. Every key and random value in it is new.
func Build(s *Shape, host string) (*Message, error) {
	secret := make([]byte, 32+s.SessionID)
	rand.Read(secret)
	return build(s, host, secret[:32], secret[32:], nil, 0)
}

// Again answers a HelloRetryRequest the way a client does: the same message with a key for the
// group the server asked for, plus the server's cookie.
func (m *Message) Again(s *Shape, host string, group uint16, cookie []byte) (*Message, error) {
	return build(s, host, m.random, m.session, cookie, group)
}

func build(s *Shape, host string, random, session, cookie []byte, only uint16) (*Message, error) {
	b := be16(int(s.Version))
	b = append(b, random...)
	b = append(b, vec8(session)...)
	b = append(b, vec16(pack(s.Ciphers))...)
	b = append(b, vec8(s.Compression)...)
	if s.HasExts {
		var all []byte
		fillers := 0
		for _, e := range s.Exts {
			t, body, err := e.bytes(host, only, &fillers)
			if err != nil {
				return nil, err
			}
			all = append(append(all, be16(int(t))...), vec16(body)...)
		}
		if cookie != nil {
			all = append(append(all, be16(extCookie)...), vec16(cookie)...)
		}
		b = append(b, vec16(all)...)
	}
	hs := append([]byte{1, byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
	rec := s.Record
	if only != 0 {
		rec = names.TLS12
	}
	var out []byte
	for len(hs) > 0 { // a record holds at most 16 KB
		n := min(len(hs), 16<<10)
		out = append(append(append(out, 22), be16(int(rec))...), vec16(hs[:n])...)
		hs = hs[n:]
	}
	return &Message{Bytes: out, random: random, session: session}, nil
}

func (e Ext) bytes(host string, only uint16, fillers *int) (uint16, []byte, error) {
	switch e.Type {
	case names.Grease:
		t := names.Grease + uint16(0x1010**fillers) // a number may not appear twice
		*fillers++
		return t, make([]byte, e.Size), nil
	case extServerName:
		return e.Type, vec16(append([]byte{0}, vec16([]byte(host))...)), nil
	case extGroups, extSignatures, extCertSigs:
		return e.Type, vec16(pack(e.List)), nil
	case extVersions:
		return e.Type, vec8(pack(e.List)), nil
	case extKeyShare:
		want := e.List
		if only != 0 {
			want = []uint16{only}
		}
		var shares []byte
		for _, g := range want {
			k := key(g)
			shares = append(append(shares, be16(int(g))...), vec16(k)...)
		}
		return e.Type, vec16(shares), nil
	case extALPN:
		var list []byte
		for _, p := range e.Names {
			list = append(list, vec8([]byte(p))...)
		}
		return e.Type, vec16(list), nil
	case extECH: // well formed "GREASE ECH" with random contents
		r := make([]byte, 1+32+144)
		rand.Read(r)
		body := append([]byte{0, 0, 1, 0, 1, r[0]}, vec16(r[1:33])...)
		return e.Type, append(body, vec16(r[33:])...), nil
	}
	if e.Body != nil {
		return e.Type, e.Body, nil
	}
	if e.Type == extTrustAnchors && e.Size >= 4 {
		// Which authorities the browser asks for could say something about the site, so they are not kept.
		// Strict servers check the form, so fill a list of the same length with names nobody uses.
		body := be16(e.Size - 2)
		for left := e.Size - 2; left > 0; {
			n := min(left, 9)
			if left-n == 1 { // an empty name is not allowed
				n--
			}
			body = append(append(body, byte(n-1)), make([]byte, n-1)...)
			left -= n
		}
		return e.Type, body, nil
	}
	return e.Type, make([]byte, e.Size), nil
}

// key makes a valid public key and forgets the private half.
func key(g uint16) []byte {
	ec := func(c ecdh.Curve) []byte {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil
		}
		return k.PublicKey().Bytes()
	}
	kem768 := func() []byte {
		k, err := mlkem.GenerateKey768()
		if err != nil {
			return nil
		}
		return k.EncapsulationKey().Bytes()
	}
	kem1024 := func() []byte {
		k, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil
		}
		return k.EncapsulationKey().Bytes()
	}
	switch g {
	case names.Grease:
		return []byte{0}
	case names.X25519:
		return ec(ecdh.X25519())
	case names.P256:
		return ec(ecdh.P256())
	case names.P384:
		return ec(ecdh.P384())
	case names.P521:
		return ec(ecdh.P521())
	case names.X448: // Go has no X448, but any 56 bytes are a public key
		k := make([]byte, 56)
		rand.Read(k)
		return k
	case names.MLKEM768:
		return kem768()
	case names.MLKEM1024:
		return kem1024()
	case names.X25519MLKEM768:
		return append(kem768(), ec(ecdh.X25519())...)
	case names.P256MLKEM768:
		return append(ec(ecdh.P256()), kem768()...)
	case names.P384MLKEM1024:
		return append(ec(ecdh.P384()), kem1024()...)
	}
	if g == 25497 { // the 2023 draft of X25519MLKEM768, still sent by some programs
		return append(ec(ecdh.X25519()), kem768()...)
	}
	// Something we do not know. No server we rehearse knows it either, so any bytes will do.
	k := make([]byte, 32)
	rand.Read(k)
	return k
}
