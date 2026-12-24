// Package watch reads the start of TLS connections from the network on Linux, and never writes to it.
package watch

import "errors"

// op is one instruction of the kernel's packet filter. Jumps are forward and relative.
type op struct {
	Code   uint16
	Jt, Jf uint8
	K      uint32
}

const maxPorts = 32

const (
	opByte, opHalf, opByteX, opHalfX = 0x30, 0x28, 0x50, 0x48 // load from the packet, X means after the IP header
	opHeader, opSetX                 = 0xb1, 0x01             // X = length of an IPv4 header, X = a constant
	opAnd, opRight, opAddX, opToX    = 0x54, 0x74, 0x0c, 0x07
	opEqual, opAny, opJump, opReturn = 0x15, 0x45, 0x05, 0x06
)

// filter runs inside the kernel, so everything it drops never reaches this program. It keeps TCP and UDP
// to the ports. From the ports it keeps only UDP, the ends of connections, and packets that start with a
// handshake or alert record. That drops downloads, which are most of the traffic. The first byte it sees
// is the start of the IP header.
func filter(ports []uint16) ([]op, error) {
	if len(ports) == 0 || len(ports) > maxPorts {
		return nil, errors.New("give between 1 and 32 ports")
	}
	type line struct {
		op
		label, yes, no string
	}
	var p []line
	add := func(code uint16, k uint32) { p = append(p, line{op: op{Code: code, K: k}}) }
	test := func(code uint16, k uint32, yes, no string) {
		p = append(p, line{op: op{Code: code, K: k}, yes: yes, no: no})
	}
	at := func(label string) { p = append(p, line{label: label}) }

	add(opByte, 0)
	add(opRight, 4)
	test(opEqual, 4, "four", "")
	test(opEqual, 6, "", "drop")
	add(opSetX, 40)
	add(opByte, 6)
	test(opJump, 0, "proto", "")
	at("four")
	add(opHalf, 6)
	test(opAny, 0x1fff, "drop", "") // later fragments have no ports
	add(opHeader, 0)
	add(opByte, 9)
	at("proto")
	test(opEqual, 17, "udp", "")
	test(opEqual, 6, "", "drop")
	add(opHalfX, 2)
	for _, q := range ports {
		test(opEqual, uint32(q), "keep", "")
	}
	add(opHalfX, 0)
	for _, q := range ports {
		test(opEqual, uint32(q), "answer", "")
	}
	test(opJump, 0, "drop", "")
	at("answer")
	add(opByteX, 13)
	test(opAny, 0x07, "keep", "") // FIN, SYN, RST
	add(opByteX, 12)              // step over the TCP header
	add(opAnd, 0xf0)
	add(opRight, 2)
	add(opAddX, 0)
	add(opToX, 0)
	add(opByteX, 1)
	test(opEqual, 3, "", "drop")
	add(opByteX, 0)
	test(opEqual, 21, "keep", "")
	test(opEqual, 22, "keep", "drop")
	at("udp")
	add(opHalfX, 2)
	for _, q := range ports {
		test(opEqual, uint32(q), "keep", "")
	}
	add(opHalfX, 0)
	for _, q := range ports {
		test(opEqual, uint32(q), "keep", "")
	}
	at("drop")
	add(opReturn, 0)
	at("keep")
	add(opReturn, 1<<18)

	labels, n := map[string]int{}, 0
	for _, l := range p {
		if l.label != "" {
			labels[l.label] = n
		} else {
			n++
		}
	}
	var out []op
	for _, l := range p {
		if l.label != "" {
			continue
		}
		jump := func(label string) int {
			if label == "" {
				return 0
			}
			return labels[label] - len(out) - 1
		}
		yes, no := jump(l.yes), jump(l.no)
		if l.Code == opJump {
			l.K, yes = uint32(yes), 0
		}
		if yes < 0 || no < 0 || yes > 255 || no > 255 {
			return nil, errors.New("the filter is too long")
		}
		l.Jt, l.Jf = uint8(yes), uint8(no)
		out = append(out, l.op)
	}
	return out, nil
}
