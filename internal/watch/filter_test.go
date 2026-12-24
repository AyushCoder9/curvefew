package watch

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// run is a small interpreter for the instructions the filter uses.
func run(t *testing.T, p []op, b []byte) bool {
	var a, x uint32
	for i := 0; i < len(p); i++ {
		o, ok := p[i], true
		load := func(at, n uint32) {
			if ok = uint64(at)+uint64(n) <= uint64(len(b)); ok {
				a = 0
				for _, c := range b[at : at+n] {
					a = a<<8 | uint32(c)
				}
			}
		}
		switch o.Code {
		case opByte:
			load(o.K, 1)
		case opHalf:
			load(o.K, 2)
		case opByteX:
			load(o.K+x, 1)
		case opHalfX:
			load(o.K+x, 2)
		case opHeader:
			x = uint32(b[o.K]&15) * 4
		case opSetX:
			x = o.K
		case opAnd:
			a &= o.K
		case opRight:
			a >>= o.K
		case opAddX:
			a += x
		case opToX:
			x = a
		case opJump:
			i += int(o.K)
		case opEqual, opAny:
			if o.Code == opEqual && a == o.K || o.Code == opAny && a&o.K != 0 {
				i += int(o.Jt)
			} else {
				i += int(o.Jf)
			}
		case opReturn:
			return o.K > 0
		default:
			t.Fatalf("unknown instruction %#x", o.Code)
		}
		if !ok {
			return false
		}
	}
	t.Fatal("ran off the end")
	return false
}

func TestFilter(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	kept := 0
	for range 400000 {
		ports := []uint16{}
		for range 1 + r.Intn(maxPorts) {
			ports = append(ports, uint16(r.Intn(60)))
		}
		p, err := filter(ports)
		if err != nil {
			t.Fatal(err)
		}
		v6, proto := r.Intn(2) == 0, []byte{6, 6, 17, 1, 50}[r.Intn(5)]
		src, dst, frag := uint16(r.Intn(90)), uint16(r.Intn(90)), 0
		at := 40
		if !v6 {
			at = 20 + 4*r.Intn(11)
		}
		head := 20 + 4*r.Intn(11)
		data := [][]byte{nil, {22, 3, 3}, {21, 3, 3}, {23, 3, 3}, {22, 4, 3}, {200, 3, 1}, {22}}[r.Intn(7)]
		b := append(make([]byte, at+head), data...)
		if v6 {
			b[0], b[6] = 0x60, proto
		} else {
			b[0], b[9] = byte(0x40|at/4), proto
			if r.Intn(4) == 0 {
				frag = 1 + r.Intn(0x1fff)
				binary.BigEndian.PutUint16(b[6:], uint16(frag))
			}
		}
		binary.BigEndian.PutUint16(b[at:], src)
		binary.BigEndian.PutUint16(b[at+2:], dst)
		flags := byte(16)
		if r.Intn(4) == 0 {
			flags |= 1 << r.Intn(3)
		}
		b[at+12], b[at+13] = byte(head/4)<<4, flags
		to, from := false, false
		for _, q := range ports {
			to, from = to || q == dst, from || q == src
		}
		start := len(data) > 1 && (data[0] == 22 || data[0] == 21) && data[1] == 3
		want := frag == 0 && (proto == 17 && (to || from) || proto == 6 && (to || from && (flags&7 != 0 || start)))
		if want {
			kept++
		}
		if got := run(t, p, b); got != want {
			t.Fatalf("v6=%v proto=%d %d>%d frag=%d data=%v flags=%d ports=%v: %v", v6, proto, src, dst, frag, data, flags, ports, got)
		}
	}
	if kept < 40000 || kept > 360000 {
		t.Errorf("only one side was tested: %d kept", kept)
	}
}
