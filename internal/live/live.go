// Package live asks a real TLS server what it would answer a client. It speaks just enough of the
// protocol to read the server's decision, and never completes a connection.
package live

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

const (
	recordAlert     = 21
	recordHandshake = 22
	recordCCS       = 20

	msgServerHello = 2
	msgServerDone  = 14
)

// The fixed "random" value that marks a ServerHello as a request to try again (RFC 8446).
const retryMagic = "\xcf\x21\xad\x74\xe5\x9a\x61\x11\xbe\x1d\x8c\x02\x1e\x65\xb8\x91\xc2\xa2\x11\x16\x7a\xbb\x8c\x5e\x07\x9e\x09\xe2\xc8\xa8\x33\x9c"

func readRecord(c net.Conn) (byte, []byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(c, head); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(head[3:]))
	if n > 17<<10 {
		return 0, nil, errors.New("record too long")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return head[0], b, err
}

type answer struct {
	retry  bool
	cookie []byte
	rules.Outcome
}

func decode(kind byte, b []byte) (answer, error) {
	var a answer
	if kind == recordAlert && len(b) >= 2 {
		a.Why = rules.WhyRefused
		if b[1] == 70 {
			a.Why = rules.WhyVersion
		}
		return a, nil
	}
	if kind != recordHandshake || len(b) < 39 || b[0] != msgServerHello {
		return a, fmt.Errorf("unexpected record type %d", kind)
	}
	end := min(len(b), 4+(int(b[1])<<16|int(b[2])<<8|int(b[3])))
	b = b[:end]
	a.OK = true
	a.Version = binary.BigEndian.Uint16(b[4:])
	a.retry = string(b[6:38]) == retryMagic
	i := 39 + int(b[38])
	if i+3 > len(b) {
		return a, io.ErrUnexpectedEOF
	}
	a.Cipher = binary.BigEndian.Uint16(b[i:])
	i += 3
	if i+2 > len(b) {
		return a, nil
	}
	for i += 2; i+4 <= len(b); {
		t, n := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		if i+4+n > len(b) {
			return a, io.ErrUnexpectedEOF
		}
		x := b[i+4 : i+4+n]
		switch {
		case t == 43 && n >= 2:
			a.Version = binary.BigEndian.Uint16(x)
		case t == 51 && n >= 2:
			a.Group = binary.BigEndian.Uint16(x)
		case t == 44 && n >= 2:
			a.cookie = append([]byte{}, x[2:]...)
		}
		i += 4 + n
	}
	return a, nil
}

// Ask sends the client's message and reports the server's decision. The error is only for things that
// went wrong around the question, such as no server at that address.
func Ask(c net.Conn, s *hello.Shape, host string) (rules.Outcome, error) {
	defer c.Close()
	refused := rules.Outcome{Why: rules.WhyRefused}
	m, err := hello.Build(s, host)
	if err != nil {
		return refused, err
	}
	if _, err := c.Write(m.Bytes); err != nil {
		return refused, nil // the server hung up while we were talking
	}
	kind, b, err := readRecord(c)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return refused, err
		}
		return refused, nil
	}
	a, err := decode(kind, b)
	if err != nil {
		return refused, err
	}
	if a.retry {
		group := a.Group
		again, err := m.Again(s, host, group, a.cookie)
		if err != nil {
			return refused, err
		}
		if _, err := c.Write(append([]byte{recordCCS, 3, 3, 0, 1, 1}, again.Bytes...)); err != nil {
			return refused, nil
		}
		for kind = recordCCS; kind == recordCCS; {
			if kind, b, err = readRecord(c); err != nil {
				return refused, nil
			}
		}
		if a, err = decode(kind, b); err != nil {
			return refused, err
		}
		a.Retry = a.OK
	}
	if a.OK && a.Version <= names.TLS12 {
		return finish12(c, a, b)
	}
	return a.Outcome, nil
}

// finish12 reads the rest of an older server's first flight, because it can still refuse there.
func finish12(c net.Conn, a answer, buf []byte) (rules.Outcome, error) {
	refused := rules.Outcome{Why: rules.WhyRefused, Version: a.Version}
	for {
		for len(buf) >= 4 {
			n := 4 + (int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3]))
			if len(buf) < n {
				break
			}
			switch buf[0] {
			case msgServerDone:
				return a.Outcome, nil
			case 12: // ServerKeyExchange names the curve
				if n >= 8 && buf[4] == 3 {
					a.Group = binary.BigEndian.Uint16(buf[5:])
				}
			}
			buf = buf[n:]
		}
		kind, more, err := readRecord(c)
		if err != nil || kind != recordHandshake || len(buf) > 256<<10 {
			return refused, nil
		}
		buf = append(append([]byte{}, buf...), more...)
	}
}
