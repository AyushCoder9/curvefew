package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const maxPacket = 256 << 10

// ErrFormat means the file is not a capture we can read.
var ErrFormat = errors.New("this is not a pcap or pcapng file")

// File feeds every packet of a Wireshark or tcpdump file to the tracker.
func File(r io.Reader, t *Tracker) (packets int, err error) {
	b := bufio.NewReaderSize(r, 1<<20)
	magic, err := b.Peek(4)
	if err != nil {
		return 0, ErrFormat
	}
	switch binary.LittleEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		packets, err = classic(b, binary.LittleEndian, t)
	case 0xd4c3b2a1, 0x4d3cb2a1:
		packets, err = classic(b, binary.BigEndian, t)
	case 0x0a0d0d0a:
		packets, err = blocks(b, t)
	default:
		return 0, ErrFormat
	}
	t.Close()
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) { // captures are often cut off at the end
		err = nil
	}
	return packets, err
}

func classic(r io.Reader, e binary.ByteOrder, t *Tracker) (int, error) {
	head := make([]byte, 24)
	if _, err := io.ReadFull(r, head); err != nil {
		return 0, ErrFormat
	}
	unit := time.Microsecond
	if m := e.Uint32(head); m == 0xa1b23c4d {
		unit = time.Nanosecond
	}
	link := e.Uint32(head[20:]) & 0xffff
	rec, buf := make([]byte, 16), make([]byte, maxPacket)
	for n := 0; ; n++ {
		if _, err := io.ReadFull(r, rec); err != nil {
			return n, err
		}
		size := e.Uint32(rec[8:])
		if size > maxPacket {
			return n, fmt.Errorf("packet %d is damaged", n+1)
		}
		if _, err := io.ReadFull(r, buf[:size]); err != nil {
			return n, err
		}
		Packet(buf[:size], link, time.Unix(int64(e.Uint32(rec)), 0).Add(time.Duration(e.Uint32(rec[4:]))*unit), t)
	}
}

type iface struct {
	link uint32
	tick time.Duration
	per  uint64 // ticks per second when they are not a round duration
}

func blocks(r *bufio.Reader, t *Tracker) (int, error) {
	var e binary.ByteOrder = binary.LittleEndian
	var ifs []iface
	n := 0
	for {
		head, err := r.Peek(12)
		if err != nil {
			return n, err
		}
		if binary.LittleEndian.Uint32(head) == 0x0a0d0d0a {
			ifs = nil
			e = binary.LittleEndian
			if binary.LittleEndian.Uint32(head[8:]) != 0x1a2b3c4d {
				e = binary.BigEndian
			}
		}
		kind, size := e.Uint32(head), e.Uint32(head[4:])
		if size < 12 || size > maxPacket+1024 || size%4 != 0 {
			return n, fmt.Errorf("block after packet %d is damaged", n)
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(r, b); err != nil {
			return n, err
		}
		body := b[8 : size-4]
		switch kind {
		case 1: // interface
			if len(body) < 8 {
				return n, ErrFormat
			}
			i := iface{link: uint32(e.Uint16(body)), per: 1e6}
			for o := body[8:]; len(o) >= 4; {
				code, l := e.Uint16(o), int(e.Uint16(o[2:]))
				if code == 0 || len(o) < 4+l {
					break
				}
				if code == 9 && l >= 1 {
					if v := o[4]; v&0x80 != 0 {
						i.per = 1 << (v & 63)
					} else {
						i.per = 1
						for range min(v, 12) {
							i.per *= 10
						}
					}
				}
				o = o[min(len(o), 4+(l+3)&^3):]
			}
			ifs = append(ifs, i)
		case 6: // enhanced packet
			if len(body) < 20 {
				continue
			}
			id, size := e.Uint32(body), int(e.Uint32(body[12:]))
			if int(id) >= len(ifs) || size > len(body)-20 {
				continue
			}
			ts := uint64(e.Uint32(body[4:]))<<32 | uint64(e.Uint32(body[8:]))
			i := ifs[id]
			when := time.Unix(int64(ts/i.per), int64(float64(ts%i.per)/float64(i.per)*1e9))
			Packet(body[20:20+size], i.link, when, t)
			n++
		case 3: // simple packet
			if len(ifs) > 0 && len(body) > 4 {
				Packet(body[4:], ifs[0].link, time.Time{}, t)
				n++
			}
		}
	}
}

// Packet strips the link header and hands the rest to the tracker.
func Packet(b []byte, link uint32, when time.Time, t *Tracker) {
	ether := func(b []byte, at int) {
		for len(b) >= at+2 {
			switch binary.BigEndian.Uint16(b[at:]) {
			case 0x8100, 0x88a8: // VLAN tags
				at += 4
			case 0x0800, 0x86dd:
				t.IP(b[at+2:], when)
				return
			default:
				return
			}
		}
	}
	switch link {
	case 1:
		ether(b, 12)
	case 0, 108: // BSD loopback
		if len(b) > 4 {
			t.IP(b[4:], when)
		}
	case 101, 12, 14, 228, 229:
		t.IP(b, when)
	case 113: // Linux "any"
		ether(b, 14)
	case 276:
		if len(b) > 20 {
			t.IP(b[20:], when)
		}
	}
}
