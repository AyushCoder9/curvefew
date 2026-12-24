package capture

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"github.com/AyushCoder9/curvefew/internal/hello"
)

// HTTP/3 hides the ClientHello behind a key anyone can derive from the packet itself (RFC 9001). It is
// there to stop accidents, not eavesdroppers, so reading it needs no secret.

type quicFlow struct {
	aead   cipher.AEAD
	hp     cipher.Block
	iv     []byte
	pieces map[int][]byte
	size   int
	replay int // packets the server has sent
	sent   int // short-header packets from the client: the handshake is over
}

func (q *quicFlow) finished() bool { return q.sent > 0 && q.replay > 0 }

type version struct {
	salt    []byte
	prefix  string
	initial byte
}

var quicVersions = map[uint32]version{
	1:          {[]byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}, "quic ", 0},
	0x6b3343cf: {[]byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}, "quicv2 ", 1},
}

func label(secret []byte, name string, n int) ([]byte, error) {
	full := "tls13 " + name
	info := append([]byte{byte(n >> 8), byte(n), byte(len(full))}, full...)
	return hkdf.Expand(sha256.New, secret, string(append(info, 0)), n)
}

func newQUIC(v version, dcid []byte) (*quicFlow, error) {
	root, err := hkdf.Extract(sha256.New, dcid, v.salt)
	if err != nil {
		return nil, err
	}
	client, err := label(root, "client in", 32)
	if err != nil {
		return nil, err
	}
	k, err1 := label(client, v.prefix+"key", 16)
	iv, err2 := label(client, v.prefix+"iv", 12)
	hp, err3 := label(client, v.prefix+"hp", 16)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	mask, err := aes.NewCipher(hp)
	return &quicFlow{aead: aead, hp: mask, iv: iv, pieces: map[int][]byte{}}, err
}

func varint(b []byte) (v, n int) {
	if len(b) == 0 {
		return 0, 0
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v = int(b[0] & 63)
	for _, x := range b[1:n] {
		v = v<<8 | int(x)
	}
	return v, n
}

func (t *Tracker) udp(src, dst, b []byte, when time.Time) {
	if len(b) < 9 {
		return
	}
	dp := binary.BigEndian.Uint16(b[2:])
	up := key{t.hash(src, b[0:2]), t.hash(dst, b[2:4])}
	down := key{up.b, up.a}
	p := b[8:]
	if f := t.flows[down]; f != nil && f.quic != nil {
		f.quic.replay++
		f.last = when
		return
	}
	f := t.flows[up]
	for len(p) > 7 {
		if p[0]&0x80 == 0 { // short header
			if f != nil && f.quic != nil {
				f.quic.sent++
				f.last = when
			}
			return
		}
		v, ok := quicVersions[binary.BigEndian.Uint32(p[1:])]
		if !ok || !t.wants(dp) {
			return
		}
		dl := int(p[5])
		if dl > 20 || len(p) < 7+dl {
			return
		}
		dcid := p[6 : 6+dl]
		at := 6 + dl
		at += 1 + int(p[at])
		if len(p) < at+2 {
			return
		}
		initial := p[0]>>4&3 == v.initial
		if initial {
			n, w := varint(p[at:])
			if w == 0 || n < 0 || n > len(p)-at-w {
				return
			}
			at += w + n
		}
		size, w := varint(p[at:])
		if w == 0 || size < 20 || size > len(p)-at-w {
			return
		}
		at += w
		end := at + size
		if !initial {
			p = p[end:]
			continue
		}
		if f == nil {
			q, err := newQUIC(v, dcid)
			if err != nil {
				return
			}
			if f = t.open(up, t.hash(src), when); f == nil {
				return
			}
			f.quic = q
		}
		f.last = when
		if f.quic != nil && f.shape == nil {
			f.quic.initial(p[:end], at)
			if s := f.quic.hello(); s != nil {
				f.shape = s
				f.quic.pieces = nil
			}
		}
		p = p[end:]
	}
}

// initial removes the packet protection and collects the CRYPTO frames.
func (q *quicFlow) initial(p []byte, at int) {
	if len(p) < at+20 || q.pieces == nil {
		return
	}
	var mask [16]byte
	q.hp.Encrypt(mask[:], p[at+4:at+20])
	head := slices.Clone(p[:at+4])
	head[0] ^= mask[0] & 15
	pn := int(head[0]&3) + 1
	number := 0
	for i := range pn {
		head[at+i] ^= mask[1+i]
		number = number<<8 | int(head[at+i])
	}
	head = head[:at+pn]
	nonce := slices.Clone(q.iv)
	for i := range 4 {
		nonce[11-i] ^= byte(number >> (8 * i))
	}
	body, err := q.aead.Open(nil, nonce, p[at+pn:], head)
	if err != nil {
		return
	}
	for len(body) > 0 {
		switch body[0] {
		case 0, 1: // padding, ping
			body = body[1:]
		case 6:
			off, a := varint(body[1:])
			if a == 0 {
				return
			}
			n, c := varint(body[1+a:])
			start := 1 + a + c
			if c == 0 || n < 0 || n > len(body)-start || off+n > hello.MaxHello || len(q.pieces) > 256 {
				return
			}
			if len(q.pieces[off]) < n {
				q.pieces[off] = slices.Clone(body[start : start+n])
			}
			body = body[start+n:]
		default:
			return // acknowledgements come after the part we need
		}
	}
}

// hello joins the pieces. Chrome sends them shuffled on purpose.
func (q *quicFlow) hello() *hello.Shape {
	var all []byte
	for {
		grew := false
		for off, d := range q.pieces {
			if off <= len(all) && off+len(d) > len(all) {
				all = append(all, d[len(all)-off:]...)
				grew = true
			}
		}
		if !grew {
			break
		}
	}
	if len(all) < 4 || all[0] != 1 {
		return nil
	}
	n := 4 + (int(all[1])<<16 | int(all[2])<<8 | int(all[3]))
	if len(all) < n {
		return nil
	}
	s, err := hello.ParseBody(all[4:n])
	if err != nil {
		return nil
	}
	return s
}
