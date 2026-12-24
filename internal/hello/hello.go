// Package hello reads the first message a TLS client sends and keeps only what the client can do.
//
// The result is a Shape. It holds no address, site name, key, ticket or random value, so it describes
// a kind of program and never a person or a connection. Build turns a Shape back into a fresh message
// that real servers answer the same way as the original.
package hello

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/AyushCoder9/curvefew/internal/names"
)

// Limits on what we are willing to read from a stranger.
const (
	MaxHello = 64 << 10
	maxExts  = 128
	maxBody  = 64 // small option bodies we keep as they are
	maxSize  = 8 << 10
)

// Extension numbers this package treats specially.
const (
	extServerName    = 0
	extStatusRequest = 5
	extGroups        = 10
	extPointFormats  = 11
	extSignatures    = 13
	extALPN          = 16
	extPadding       = 21
	extTicket        = 35
	extPSK           = 41
	extEarlyData     = 42
	extVersions      = 43
	extCookie        = 44
	extCertSigs      = 50
	extKeyShare      = 51
	extTrustAnchors  = 0xca34
	extECH           = 0xfe0d
	extRenegotiation = 0xff01
)

// Ext is one extension, reduced to its abilities.
type Ext struct {
	Type  uint16   `json:"t"`
	List  []uint16 `json:"l,omitempty"` // groups, signatures, versions, or the groups keys were sent for
	Body  []byte   `json:"b,omitempty"` // short option bodies with a fixed meaning
	Names []string `json:"s,omitempty"` // application protocols from a known list
	Size  int      `json:"n,omitempty"` // for anything else, only how long it was
}

// Shape is what a client offers.
type Shape struct {
	Record      uint16   `json:"rec"`
	Version     uint16   `json:"ver"`
	SessionID   int      `json:"sid"`
	Ciphers     []uint16 `json:"ciphers"`
	Compression []byte   `json:"comp"`
	HasExts     bool     `json:"hasExt"`
	Exts        []Ext    `json:"exts"`
}

var (
	ErrShort    = errors.New("the message is cut short")
	ErrNotHello = errors.New("not a TLS ClientHello")
	ErrTooLong  = errors.New("the message is longer than any real client sends")
)

// Application protocol names are free text chosen by the client, so only known ones are kept.
var knownProtocols = map[string]bool{"h2": true, "h3": true, "http/1.1": true, "http/1.0": true, "http/0.9": true, "spdy/3.1": true, "spdy/3": true, "spdy/2": true, "acme-tls/1": true, "postgresql": true, "mqtt": true, "imap": true, "pop3": true, "ftp": true, "smtp": true, "dot": true, "grpc-exp": true}

const otherProtocol = "other"

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}
func (r *reader) u8() int {
	if b := r.take(1); b != nil {
		return int(b[0])
	}
	return 0
}
func (r *reader) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}
func (r *reader) vec8() []byte  { return r.take(r.u8()) }
func (r *reader) vec16() []byte { return r.take(r.u16()) }

func numbers(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.BigEndian.Uint16(b[i:])
		if names.IsGrease(v) {
			v = names.Grease
		}
		out = append(out, v)
	}
	return out
}

// Need reports how many bytes the whole message takes, given its beginning. It returns 0 when more
// bytes are needed to tell. Large post-quantum keys often split the message over packets and records.
func Need(b []byte) (int, error) {
	total, want := 0, -1
	have := 0
	var head []byte
	for {
		if len(b) < total+5 {
			if len(b) > 0 && b[0] != 22 {
				return 0, ErrNotHello
			}
			return 0, nil
		}
		if b[total] != 22 {
			return 0, ErrNotHello
		}
		l := int(binary.BigEndian.Uint16(b[total+3:]))
		body := b[total+5 : min(len(b), total+5+l)]
		if len(head) < 4 {
			head = append(head, body[:min(len(body), 4-len(head))]...)
		}
		if want < 0 && len(head) == 4 {
			if head[0] != 1 {
				return 0, ErrNotHello
			}
			want = 4 + int(head[1])<<16 + int(head[2])<<8 + int(head[3])
			if want > MaxHello {
				return 0, ErrTooLong
			}
		}
		have += l
		total += 5 + l
		if want >= 0 && have >= want {
			return total, nil
		}
		if total > MaxHello+1024 || l == 0 {
			return 0, ErrTooLong
		}
	}
}

func join(raw []byte) (record uint16, body []byte, err error) {
	n, err := Need(raw)
	if err != nil {
		return 0, nil, err
	}
	if n == 0 || len(raw) < n {
		return 0, nil, ErrShort
	}
	record = binary.BigEndian.Uint16(raw[1:])
	var hs []byte
	for p := 0; p < n; {
		l := int(binary.BigEndian.Uint16(raw[p+3:]))
		hs = append(hs, raw[p+5:p+5+l]...)
		p += 5 + l
	}
	l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	return record, hs[4 : 4+l], nil
}

// Parse reads raw TLS records that start with a ClientHello.
func Parse(raw []byte) (*Shape, error) {
	record, body, err := join(raw)
	if err != nil {
		return nil, err
	}
	s, err := ParseBody(body)
	if s != nil {
		s.Record = record
	}
	return s, err
}

// ParseBody reads a ClientHello without its record and handshake headers, the form QUIC carries.
func ParseBody(body []byte) (*Shape, error) {
	r := &reader{b: body}
	s := &Shape{Record: 0x0301, Version: uint16(r.u16())}
	r.take(32)
	s.SessionID = len(r.vec8())
	s.Ciphers = numbers(r.vec16())
	s.Compression = bytes.Clone(r.vec8())
	if r.bad || s.SessionID > 32 {
		return nil, ErrShort
	}
	if len(r.b) < 2 {
		return s, nil
	}
	s.HasExts = true
	x := &reader{b: r.vec16()}
	if r.bad {
		return nil, ErrShort
	}
	for len(x.b) > 0 {
		t := uint16(x.u16())
		b := x.vec16()
		if x.bad {
			return nil, ErrShort
		}
		if len(s.Exts) >= maxExts {
			return nil, ErrTooLong
		}
		if e, keep := reduce(t, b); keep {
			s.Exts = append(s.Exts, e)
		}
	}
	return s, nil
}

func reduce(t uint16, b []byte) (Ext, bool) {
	e := Ext{Type: t}
	in := &reader{b: b}
	switch {
	case names.IsGrease(t):
		e.Type, e.Size = names.Grease, min(len(b), maxSize)
	case t == extServerName, t == extTicket, t == extECH:
		// remember only that it was there
	case t == extPSK, t == extEarlyData, t == extCookie:
		return e, false // belongs to one session
	case t == extGroups, t == extSignatures, t == extCertSigs:
		e.List = numbers(in.vec16())
	case t == extVersions:
		e.List = numbers(in.vec8())
	case t == extKeyShare:
		shares := &reader{b: in.vec16()}
		for len(shares.b) > 0 && !shares.bad {
			g := uint16(shares.u16())
			shares.vec16()
			if shares.bad {
				break
			}
			if names.IsGrease(g) {
				g = names.Grease
			}
			e.List = append(e.List, g)
		}
	case t == extALPN:
		list := &reader{b: in.vec16()}
		for len(list.b) > 0 && !list.bad {
			p := string(list.vec8())
			if !knownProtocols[p] {
				p = otherProtocol
			}
			if !slices.Contains(e.Names, p) || p != otherProtocol {
				e.Names = append(e.Names, p)
			}
		}
	case t == extStatusRequest:
		e.Body = []byte{1, 0, 0, 0, 0}
	case t == extRenegotiation:
		e.Body = []byte{0}
	case small[t] && len(b) <= maxBody:
		e.Body = bytes.Clone(b)
	default:
		e.Size = min(len(b), maxSize)
	}
	return e, true
}

// Extensions whose short body is a list of options, with nothing personal in it.
var small = map[uint16]bool{1: true, extPointFormats: true, 15: true, 17: true, 18: true, 22: true, 23: true, 27: true, 28: true, 34: true, 45: true, 49: true, 17513: true, 17613: true}

func (s *Shape) list(t uint16) ([]uint16, bool) {
	for _, e := range s.Exts {
		if e.Type == t {
			return e.List, true
		}
	}
	return nil, false
}

// Has reports whether an extension was present.
func (s *Shape) Has(t uint16) bool { _, ok := s.list(t); return ok }

func (s *Shape) Groups() ([]uint16, bool)     { return s.list(extGroups) }
func (s *Shape) Signatures() ([]uint16, bool) { return s.list(extSignatures) }

// CertSignatures lists the signatures the client accepts on certificates, when it says so separately.
func (s *Shape) CertSignatures() ([]uint16, bool) { return s.list(extCertSigs) }
func (s *Shape) KeysSent() ([]uint16, bool)       { return s.list(extKeyShare) }

// Versions lists the protocol versions the client accepts, newest first.
func (s *Shape) Versions() []uint16 {
	var out []uint16
	if l, ok := s.list(extVersions); ok {
		for _, v := range l {
			if v >= 0x0300 && v <= names.TLS13 {
				out = append(out, v)
			}
		}
	} else {
		for v := min(s.Version, names.TLS12); v >= 0x0300; v-- {
			out = append(out, v)
		}
	}
	slices.SortFunc(out, func(a, b uint16) int { return int(b) - int(a) })
	return out
}

// ID is a short fingerprint. Clients that shuffle their extensions on every connection, as Chrome does,
// still get one ID.
func (s *Shape) ID() string {
	c := *s
	c.SessionID = 0
	c.Exts = nil
	for _, e := range s.Exts {
		if e.Type == extPadding || e.Type == names.Grease {
			continue
		}
		e.Size = 0
		c.Exts = append(c.Exts, e)
	}
	slices.SortStableFunc(c.Exts, func(a, b Ext) int { return int(a.Type) - int(b.Type) })
	b, _ := json.Marshal(c) // plain structs of numbers cannot fail
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}
