package capture

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

func read(t *testing.T, name string) []Seen {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Seen
	if _, err := File(f, NewTracker(nil, func(s Seen) { out = append(out, s) })); err != nil {
		t.Fatal(err)
	}
	return out
}

// tcp.pcap was recorded from curl and nginx with known results: two TLS 1.3 connections and one TLS 1.2
// connection worked, the server refused two, curl rejected the certificate twice, and one was plain HTTP.
func TestKnownOutcomes(t *testing.T) {
	seen := read(t, "tcp.pcap")
	want := []bool{true, true, true, false, false, false, false}
	if len(seen) != len(want) {
		t.Fatalf("saw %d connections, want %d", len(seen), len(want))
	}
	for i, s := range seen {
		if s.Finished != want[i] {
			t.Errorf("connection %d: finished=%v", i, s.Finished)
		}
	}
}

// ssh.pcap was recorded from OpenSSH with known results: one connection got through, the server refused
// one, the client rejected the host key once, and one more got through with other methods.
func TestKnownSSH(t *testing.T) {
	seen := read(t, "ssh.pcap")
	want := []bool{true, false, false, true}
	if len(seen) != len(want) {
		t.Fatalf("saw %d connections, want %d", len(seen), len(want))
	}
	for i, s := range seen {
		if s.SSH == nil || s.Finished != want[i] || !strings.HasPrefix(s.SSH.Name(), "OpenSSH 10.") {
			t.Errorf("connection %d: %+v", i, s)
		}
	}
	if !ssh.PostQuantum(seen[0].SSH.Kex[0]) || seen[3].SSH.Ciphers[0] != "aes256-ctr" {
		t.Errorf("offers %+v and %+v", seen[0].SSH, seen[3].SSH)
	}
}

func TestHTTP3(t *testing.T) {
	seen := read(t, "http3.pcap")
	quic := 0
	for _, s := range seen {
		if s.QUIC {
			quic++
			if g, _ := s.Shape.Groups(); len(g) == 0 || !s.Finished {
				t.Errorf("finished=%v groups=%v", s.Finished, g)
			}
		}
	}
	if quic == 0 {
		t.Fatal("no HTTP/3 connection found")
	}
}

// The example packet from RFC 9001, appendix A.2.
func TestRFC9001(t *testing.T) {
	h, err := os.ReadFile("testdata/rfc9001-client-initial.hex")
	if err != nil {
		t.Fatal(err)
	}
	p, err := hex.DecodeString(string(bytes.TrimSpace(h)))
	if err != nil {
		t.Fatal(err)
	}
	var out []Seen
	tr := NewTracker(nil, func(s Seen) { out = append(out, s) })
	tr.IP(udp(p), time.Now())
	tr.Close()
	if len(out) != 1 {
		t.Fatal("the packet was not read")
	}
	if g, _ := out[0].Shape.Groups(); len(g) != 3 || g[0] != names.X25519 {
		t.Errorf("groups %v", g)
	}
}

func ip4(proto byte, src, dst byte, body []byte) []byte {
	b := make([]byte, 20, 20+len(body))
	b[0], b[8], b[9], b[15], b[19] = 0x45, 64, proto, src, dst
	binary.BigEndian.PutUint16(b[2:], uint16(20+len(body)))
	return append(b, body...)
}

func udp(p []byte) []byte {
	b := make([]byte, 8, 8+len(p))
	binary.BigEndian.PutUint16(b, 50000)
	binary.BigEndian.PutUint16(b[2:], 443)
	return ip4(17, 1, 2, append(b, p...))
}

func tcp(seq uint32, flags byte, p []byte) []byte {
	b := make([]byte, 20, 20+len(p))
	binary.BigEndian.PutUint16(b, 50000)
	binary.BigEndian.PutUint16(b[2:], 443)
	binary.BigEndian.PutUint32(b[4:], seq)
	b[12], b[13] = 5<<4, flags
	return ip4(6, 1, 2, append(b, p...))
}

// Post-quantum messages are split over packets, which can arrive in any order and more than once.
func TestReassembly(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	for _, c := range clients.Lab() {
		for range 20 {
			m, err := hello.Build(c.Shape, "a.test")
			if err != nil {
				t.Fatal(err)
			}
			var parts [][]byte
			start := uint32(r.Uint32()) // sequence numbers wrap around
			for at := 0; at < len(m.Bytes); {
				n := min(1+r.Intn(900), len(m.Bytes)-at)
				parts = append(parts, tcp(start+1+uint32(at), flagACK, m.Bytes[at:at+n]))
				if r.Intn(4) == 0 {
					parts = append(parts, parts[len(parts)-1])
				}
				at += n
			}
			if len(parts) > maxHeld {
				continue
			}
			r.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
			var got []Seen
			tr := NewTracker([]uint16{443}, func(s Seen) { got = append(got, s) })
			tr.IP(tcp(start, flagSYN, nil), time.Now())
			for _, p := range parts {
				tr.IP(p, time.Now())
			}
			tr.Close()
			if len(got) != 1 || got[0].Shape.ID() != c.ID {
				t.Fatalf("%s: lost in reassembly", c.Name)
			}
		}
	}
}

// A sequence number exactly half way round the circle has no opposite as an int32. One forged packet like
// that used to crash the watcher. Fuzzing found it.
func TestSequenceNumbersHalfWayRound(t *testing.T) {
	for _, far := range []uint32{1<<31 - 1, 1 << 31, 1<<31 + 1} {
		for _, late := range []bool{false, true} {
			tr := NewTracker(nil, func(Seen) {})
			tr.IP(tcp(7, flagSYN, nil), time.Now())
			if late { // the same from the queue of early packets
				tr.IP(tcp(8+far-5, flagACK, []byte{22, 3, 1}), time.Now())
			}
			tr.IP(tcp(8+far, flagACK, []byte{22, 3, 1, 0, 5, 1}), time.Now())
			tr.IP(tcp(8, flagACK, []byte{22, 3, 1, 0, 5, 1}), time.Now())
			tr.Close()
		}
	}
}

func FuzzFile(f *testing.F) {
	for _, n := range []string{"tcp.pcap", "http3.pcap", "ssh.pcap"} {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b[:min(len(b), 6000)])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = File(bytes.NewReader(b), NewTracker(nil, func(Seen) {}))
	})
}

func FuzzPacket(f *testing.F) {
	h, _ := os.ReadFile("testdata/rfc9001-client-initial.hex")
	p, _ := hex.DecodeString(string(bytes.TrimSpace(h)))
	f.Add(udp(p))
	f.Add(tcp(1, flagACK, []byte("SSH-2.0-x\r\n\x00\x00\x00\x0c\x0a\x15")))
	f.Add(tcp(1, flagACK, []byte{22, 3, 1, 0, 5, 1, 0, 0, 1, 0}))
	f.Fuzz(func(t *testing.T, b []byte) {
		tr := NewTracker(nil, func(Seen) {})
		tr.IP(b, time.Now())
		tr.IP(b, time.Now())
		tr.Close()
	})
}
