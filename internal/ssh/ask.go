package ssh

import (
	"bufio"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/rules"
)

func text(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }

// frame wraps a message in an unencrypted packet.
func frame(body []byte) []byte {
	pad := 8 - (5+len(body))%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(body)+pad))
	out = append(append(out, byte(pad)), body...)
	return append(out, make([]byte, pad)...)
}

// Build turns a shape back into a fresh first message that a server answers the same way as the original.
func Build(s *Shape) []byte {
	back := Back{s.Ciphers, s.MACs}
	if s.Back != nil {
		back = *s.Back
	}
	b := make([]byte, 17)
	b[0] = msgKexInit
	rand.Read(b[1:])
	for _, l := range [][]string{s.Kex, s.HostKeys, s.Ciphers, back.Ciphers, s.MACs, back.MACs, {"none"}, {"none"}, nil, nil} {
		b = append(b, text([]byte(strings.Join(l, ",")))...)
	}
	return append([]byte("SSH-2.0-curvefew\r\n"), frame(append(b, 0, 0, 0, 0, 0))...)
}

// opening is the client's next message, with a fresh key of the right kind.
func opening(kex string) ([]byte, error) {
	point := func(c ecdh.Curve) []byte {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		return k.PublicKey().Bytes()
	}
	lattice := func() []byte {
		k, err := mlkem.GenerateKey768()
		if err != nil {
			panic(err)
		}
		return k.EncapsulationKey().Bytes()
	}
	number := func(bits int) []byte { // any large number will do, because we never finish the exchange
		n := make([]byte, bits/8-8)
		rand.Read(n)
		n[0] = n[0]&0x7f | 0x40
		return text(new(big.Int).SetBytes(n).Bytes())
	}
	switch {
	case strings.HasPrefix(kex, "curve25519-"):
		return append([]byte{30}, text(point(ecdh.X25519()))...), nil
	case strings.HasPrefix(kex, "mlkem768x25519-"):
		return append([]byte{30}, text(append(lattice(), point(ecdh.X25519())...))...), nil
	case strings.HasPrefix(kex, "sntrup761x25519-"):
		return append([]byte{30}, text(append(make([]byte, 1158), point(ecdh.X25519())...))...), nil
	case kex == "ecdh-sha2-nistp256":
		return append([]byte{30}, text(point(ecdh.P256()))...), nil
	case kex == "ecdh-sha2-nistp384":
		return append([]byte{30}, text(point(ecdh.P384()))...), nil
	case kex == "ecdh-sha2-nistp521":
		return append([]byte{30}, text(point(ecdh.P521()))...), nil
	case strings.HasPrefix(kex, "diffie-hellman-group-exchange-"):
		b := []byte{34}
		for _, n := range []uint32{2048, 3072, 8192} {
			b = binary.BigEndian.AppendUint32(b, n)
		}
		return b, nil
	case strings.HasPrefix(kex, "diffie-hellman-group1-"):
		return append([]byte{30}, number(1024)...), nil
	case strings.HasPrefix(kex, "diffie-hellman-group"):
		return append([]byte{30}, number(2048)...), nil
	}
	return nil, fmt.Errorf("cannot ask a server about %s", kex)
}

func readPacket(r *bufio.Reader) ([]byte, error) {
	head := make([]byte, 5)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	n, pad := int(binary.BigEndian.Uint32(head)), int(head[4])
	if n < 2 || n > maxPacket || pad+1 >= n {
		return nil, ErrNotHello
	}
	b := make([]byte, n-1)
	_, err := io.ReadFull(r, b)
	return b[:n-1-pad], err
}

// Ask plays the client towards a real server, up to the server's signed answer. The error is only for
// things that went wrong around the question.
func Ask(c net.Conn, s *Shape) (rules.Outcome, error) {
	defer c.Close()
	refused := rules.Outcome{Why: rules.WhyRefused}
	r := bufio.NewReader(c)
	said, err := r.ReadString('\n')
	if err != nil || !strings.HasPrefix(said, "SSH-2.0-") {
		return refused, fmt.Errorf("no SSH server answered: %w", errors.Join(err, ErrNotHello))
	}
	if _, err := c.Write(Build(s)); err != nil {
		return refused, err
	}
	body, err := readPacket(r)
	if err != nil {
		return refused, err
	}
	l, err := proposal(body)
	if err != nil {
		return refused, err
	}
	// What both sides must now have picked, from the server's own list.
	o := Predict(s, &Settings{Kex: l[0], HostKeys: l[1], Ciphers: l[2], MACs: l[4]})
	kex := o.Kex
	if !o.OK {
		// Send something anyway. The server is the one to say no.
		kex = "curve25519-sha256"
	}
	next, err := opening(kex)
	if err != nil {
		return refused, err
	}
	if _, err := c.Write(frame(next)); err != nil {
		return refused, nil
	}
	body, err = readPacket(r)
	var slow net.Error
	switch {
	case errors.As(err, &slow) && slow.Timeout():
		return refused, err
	case err != nil || len(body) == 0 || body[0] != 31: // 31 is the server's half of the exchange
		if !o.OK {
			return o, nil
		}
		return refused, nil
	case !o.OK:
		return refused, errors.New("the server went on although nothing matches")
	}
	return o, nil
}
