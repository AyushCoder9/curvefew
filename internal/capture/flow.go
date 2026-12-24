// Package capture finds TLS and SSH clients in network packets. It reads only the first message of each
// connection and the sizes of what follows. It never decrypts traffic and never keeps an address.
package capture

import (
	"encoding/binary"
	"hash/maphash"
	"time"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

// Seen is one client connection, reported once its fate is known.
type Seen struct {
	Shape    *hello.Shape
	SSH      *ssh.Shape // set instead of Shape for an SSH client
	Finished bool       // the handshake completed and data followed
	When     time.Time
	Client   uint64 // a random-keyed hash, good only for telling clients apart while the program runs
	QUIC     bool
}

// Limits against floods. A flow that is over any of them is dropped.
const (
	maxFlows   = 1 << 16
	maxHeld    = 24 // out-of-order segments per direction
	flowLife   = 30 * time.Second
	alertSize  = 19 // an encrypted TLS 1.3 alert is always this long
	maxPending = hello.MaxHello + 8<<10
)

type side struct {
	next    uint32
	started bool
	held    map[uint32][]byte
	head    [6]byte // record header being read, and the first byte inside
	have    int
	skip    int
}

type flow struct {
	client   side
	first    []byte
	shape    *hello.Shape
	refused  bool
	answered bool // the server got as far as a hello
	data     int  // steps the client has taken since
	alert    bool
	last     time.Time
	who      uint64
	done     bool
	quic     *quicFlow
	ssh      *ssh.Reader
}

type key struct{ a, b uint64 }

// Tracker follows connections. It is not safe for use by several goroutines at once.
type Tracker struct {
	flows map[key]*flow
	seed  maphash.Seed
	out   func(Seen)
	Lost  int // flows dropped because of a limit
	ports map[uint16]bool
	swept time.Time
}

// NewTracker reports clients that connect to one of the ports. With no ports, it takes every TLS connection.
func NewTracker(ports []uint16, out func(Seen)) *Tracker {
	t := &Tracker{flows: map[key]*flow{}, seed: maphash.MakeSeed(), out: out, ports: map[uint16]bool{}}
	for _, p := range ports {
		t.ports[p] = true
	}
	return t
}

func (t *Tracker) wants(port uint16) bool { return len(t.ports) == 0 || t.ports[port] }

func (t *Tracker) hash(parts ...[]byte) uint64 {
	var h maphash.Hash
	h.SetSeed(t.seed)
	for _, p := range parts {
		h.Write(p)
		h.WriteByte(0)
	}
	return h.Sum64()
}

const (
	flagFIN = 1
	flagSYN = 2
	flagRST = 4
	flagACK = 16
)

// IP takes one IP packet.
func (t *Tracker) IP(b []byte, when time.Time) {
	if len(b) < 20 {
		return
	}
	var src, dst, body []byte
	var proto byte
	switch b[0] >> 4 {
	case 4:
		n := int(b[0]&15) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if total == 0 { // segmentation offload leaves the length out
			total = len(b)
		}
		if n < 20 || total < n || len(b) < n || binary.BigEndian.Uint16(b[6:])&0x1fff != 0 {
			return
		}
		src, dst, proto, body = b[12:16], b[16:20], b[9], b[n:min(total, len(b))]
	case 6:
		if len(b) < 40 {
			return
		}
		src, dst, proto = b[8:24], b[24:40], b[6]
		body = b[40:]
		if n := int(binary.BigEndian.Uint16(b[4:])); n > 0 && n < len(body) {
			body = body[:n]
		}
		for range 4 { // step over the common extension headers
			if proto != 0 && proto != 43 && proto != 60 || len(body) < 8 {
				break
			}
			n := 8 + int(body[1])*8
			if len(body) < n {
				return
			}
			proto, body = body[0], body[n:]
		}
	default:
		return
	}
	switch proto {
	case 6:
		t.tcp(src, dst, body, when)
	case 17:
		t.udp(src, dst, body, when)
	}
	if when.Sub(t.swept) > 5*time.Second || t.swept.IsZero() {
		t.swept = when
		for k, f := range t.flows {
			if when.Sub(f.last) > flowLife {
				t.finish(f)
				delete(t.flows, k)
			}
		}
	}
}

// Close reports everything still open.
func (t *Tracker) Close() {
	for k, f := range t.flows {
		t.finish(f)
		delete(t.flows, k)
	}
}

func (t *Tracker) finish(f *flow) {
	if f.ssh != nil && f.ssh.Shape != nil && !f.done {
		f.done = true
		t.out(Seen{SSH: f.ssh.Shape, Finished: f.ssh.Finished, When: f.last, Client: f.who})
	}
	if f.done || f.shape == nil {
		return
	}
	f.done = true
	ok := !f.refused && !f.alert && f.data >= 2
	if f.quic != nil {
		ok = f.quic.finished()
	}
	t.out(Seen{Shape: f.shape, Finished: ok, When: f.last, Client: f.who, QUIC: f.quic != nil})
}

func (t *Tracker) open(k key, who uint64, when time.Time) *flow {
	if len(t.flows) >= maxFlows {
		t.Lost++
		return nil
	}
	f := &flow{who: who, last: when}
	t.flows[k] = f
	return f
}

func (t *Tracker) tcp(src, dst, b []byte, when time.Time) {
	if len(b) < 20 {
		return
	}
	dp := binary.BigEndian.Uint16(b[2:])
	n := int(b[12]>>4) * 4
	if n < 20 || len(b) < n {
		return
	}
	seq, flags, data := binary.BigEndian.Uint32(b[4:]), b[13], b[n:]
	up := key{t.hash(src, b[0:2]), t.hash(dst, b[2:4])}
	down := key{up.b, up.a}
	f, fromClient := t.flows[up], true
	if f == nil {
		if f = t.flows[down]; f != nil {
			fromClient = false
		}
	}
	if f == nil {
		// A new flow starts with a SYN, or, if we joined late, with a TLS handshake record.
		late := len(data) > 5 && (data[0] == 22 && data[1] == 3 || string(data[:4]) == "SSH-")
		if flags&flagSYN != 0 && flags&flagACK != 0 || flags&flagSYN == 0 && !late || !t.wants(dp) {
			return
		}
		if f = t.open(up, t.hash(src), when); f == nil {
			return
		}
	}
	f.last = when
	switch s := &f.client; {
	case !fromClient:
		// Only the start of an answer matters, and it always starts a packet. The watcher's filter relies on this.
		if len(data) > 1 && data[1] == 3 && f.data == 0 {
			f.answered = f.answered || data[0] == 22
			f.refused = f.refused || data[0] == 21
		}
	case flags&flagSYN != 0:
		s.next, s.started = seq+1, true
		return
	case len(data) > 0:
		if !s.started {
			s.next, s.started = seq, true
		}
		s.push(seq, data, func(p []byte) { t.bytes(f, p) })
	}
	known := f.done || f.ssh != nil && f.ssh.Finished || f.shape != nil && (f.refused || f.alert || f.data >= 2)
	if known || flags&(flagFIN|flagRST) != 0 && (f.shape != nil || f.ssh != nil || fromClient) {
		t.finish(f)
		delete(t.flows, up)
		delete(t.flows, down)
	}
}

// push puts segments back in order.
func (s *side) push(seq uint32, data []byte, use func([]byte)) {
	for {
		gap := int32(seq - s.next)
		if gap > 0 {
			if s.held == nil {
				s.held = map[uint32][]byte{}
			}
			if len(s.held) < maxHeld {
				s.held[seq] = append([]byte{}, data...)
			}
			return
		}
		if old := int(s.next - seq); old < len(data) { // unsigned, because the lowest int32 has no opposite
			data = data[old:]
			use(data)
			s.next += uint32(len(data))
		}
		found := false
		for q, d := range s.held {
			if int32(q-s.next) <= 0 {
				seq, data, found = q, d, true
				delete(s.held, q)
				break
			}
		}
		if !found {
			return
		}
	}
}

func (t *Tracker) bytes(f *flow, p []byte) {
	if f.done {
		return
	}
	if f.ssh == nil && f.shape == nil && len(f.first) == 0 && p[0] == 'S' {
		f.ssh = &ssh.Reader{}
	}
	if f.ssh != nil {
		if err := f.ssh.Write(p); err != nil && f.ssh.Shape == nil {
			f.done = true
		}
		return
	}
	if f.shape == nil {
		f.first = append(f.first, p...)
		n, err := hello.Need(f.first)
		if err != nil || len(f.first) > maxPending {
			f.done, f.first = true, nil // not TLS
			return
		}
		if n == 0 || len(f.first) < n {
			return
		}
		s, err := hello.Parse(f.first[:n])
		if err != nil {
			f.done, f.first = true, nil
			return
		}
		f.shape = s
		p, f.first = f.first[n:], nil
	}
	f.client.records(p, func(kind byte, size int, first byte) {
		switch {
		case kind == 21:
			f.alert = f.alert || f.data < 2
		case kind == 23:
			if f.data == 0 && size == alertSize {
				f.alert = true
			}
			f.data++
		case kind == 22 && f.data == 0 && f.answered && first != 1:
			f.data = 1 // TLS 1.2 sends its last handshake message this way. 1 is a second hello, after a retry
		}
	})
}

// records walks over record headers and skips the bodies.
func (s *side) records(p []byte, each func(kind byte, size int, first byte)) {
	for len(p) > 0 {
		if s.skip > 0 {
			n := min(s.skip, len(p))
			s.skip -= n
			p = p[n:]
			continue
		}
		s.head[s.have] = p[0]
		s.have++
		p = p[1:]
		size := int(binary.BigEndian.Uint16(s.head[3:]))
		if s.have == 5 && size == 0 || s.have == 6 {
			s.have, s.skip = 0, max(size-1, 0)
			each(s.head[0], size, s.head[5])
		}
	}
}
