package ring

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/box"
	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
)

// Two listeners inside the same HAProxy stand in for the old and new servers.
const servers = `
frontend old
    bind 127.0.0.1:8001 ssl crt /box/p256.both.pem ssl-min-ver TLSv1.2
    mode http
    http-request return status 200 content-type text/plain string old
frontend new
    bind 127.0.0.1:8002 ssl crt /box/p256.both.pem ssl-min-ver TLSv1.3 %s
    mode http
    http-request return status 200 content-type text/plain string new
`

func gate(t *testing.T, extra string, protected ...*hello.Shape) (*box.Server, Control) {
	t.Helper()
	if os.Getenv("CURVEFEW_DOCKER") == "" {
		t.Skip("set CURVEFEW_DOCKER=1 to run against a real HAProxy")
	}
	p := Plan{Listen: "0.0.0.0:8443", Old: "127.0.0.1:8001", New: "127.0.0.1:8002", Door: "0.0.0.0:8444", Socket: "ipv4@0.0.0.0:9999", Dir: "/box", Protected: protected}
	cfg, err := p.Config()
	if err != nil {
		t.Fatal(err)
	}
	s, err := box.Files(t.Context(), map[string]string{"haproxy.cfg": cfg + fmt.Sprintf(servers, extra), "curvefew.lua": Lua, "protected.lst": p.ProtectedList()}, []int{8443, 8444, 9999})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, NewControl(s.Address(9999))
}

// macOS queues at most 128 new connections and resets the rest, with or without the gate.
var slots = make(chan struct{}, 96)

// ask makes one real request and says which server answered.
func ask(addr string, c *tls.Config) string {
	slots <- struct{}{}
	defer func() { <-slots }()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "unreachable"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	tc := tls.Client(conn, c)
	if _, err := io.WriteString(tc, "GET / HTTP/1.0\r\n\r\n"); err != nil {
		return "failed: " + err.Error()
	}
	b, _ := io.ReadAll(tc)
	switch {
	case strings.HasSuffix(string(b), "old"):
		return "old"
	case strings.HasSuffix(string(b), "new"):
		return "new"
	}
	return fmt.Sprintf("failed: read %q", b)
}

var suites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}

// client number n offers its own mix, so the gate sees each as somebody else.
func client(n int, modern bool) *tls.Config {
	c := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	if !modern {
		c.MaxVersion = tls.VersionTLS12
	}
	for i, s := range suites {
		if n&(1<<i) != 0 || i == 0 {
			c.CipherSuites = append(c.CipherSuites, s)
		}
	}
	c.CurvePreferences = [][]tls.CurveID{{tls.CurveP256}, {tls.CurveP384, tls.CurveP256}, {tls.X25519, tls.CurveP256}, {tls.X25519MLKEM768, tls.CurveP256}}[n/32%4]
	return c
}

func open(t *testing.T, c Control, w Window) (chan Count, context.CancelFunc) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan Count, 1)
	go func() {
		n, err := c.Run(ctx, w)
		if err != nil {
			t.Error(err)
		}
		done <- n
	}()
	time.Sleep(700 * time.Millisecond)
	return done, stop
}

// Partners can try the new settings at any time, without a window and without using up a live try.
func TestPartnerDoor(t *testing.T) {
	s, c := gate(t, "")
	for range 3 {
		if got := ask(s.Address(8444), client(1, true)); got != "new" {
			t.Errorf("a modern client got %q at the door", got)
		}
		if got := ask(s.Address(8444), client(1, false)); !strings.HasPrefix(got, "failed") {
			t.Errorf("an old client got %q at the door", got)
		}
		if got := ask(s.Address(8443), client(1, false)); got != "old" {
			t.Errorf("the live side answered %q", got)
		}
	}
	if st, err := c.Status(t.Context()); err != nil || st.Tried+st.Passed != 0 {
		t.Errorf("%+v %v", st, err)
	}
}

func TestNobodyFailsTwice(t *testing.T) {
	s, c := gate(t, "")
	addr := s.Address(8443)
	if got := ask(addr, client(0, false)); got != "old" {
		t.Fatalf("with no window open a client got %q", got)
	}
	for round := range 2 {
		done, stop := open(t, c, Window{For: time.Minute, Bet: NewBet(0.005, 1e300)})
		const each = 12
		var wg sync.WaitGroup
		var mu sync.Mutex
		fails, news, why := map[int]int{}, map[int]int{}, map[string]int{}
		for n := range 24 {
			modern := n%2 == 0
			cfg := client(n*2, modern)
			if got := ask(addr, cfg); round == 0 && got != "old" {
				t.Errorf("client %d was tried before it was known to work: %s", n, got)
			}
			wg.Go(func() {
				time.Sleep(300 * time.Millisecond)
				for burst := range 2 {
					var in sync.WaitGroup
					for range each {
						in.Go(func() {
							got := ask(addr, cfg)
							mu.Lock()
							defer mu.Unlock()
							switch got {
							case "old":
							case "new":
								news[n]++
							default:
								fails[n]++
								why[fmt.Sprintf("client %d: %s", n, got)]++
							}
						})
					}
					in.Wait()
					_ = burst
					time.Sleep(300 * time.Millisecond)
				}
			})
		}
		wg.Wait()
		stop()
		count := <-done
		t.Logf("round %d: %d tried, %d passed, %d failed; clients saw %v", round, count.Tried, count.Passed, count.Failed, why)
		for n := range 24 {
			modern, most := n%2 == 0, 1
			if round == 1 {
				most = 0 // it had its one try last time
			}
			if modern && (fails[n] != 0 || news[n] < each) {
				t.Errorf("modern client %d: %d failures, %d answers from the new settings", n, fails[n], news[n])
			}
			if !modern && fails[n] > most {
				t.Errorf("old client %d failed %d times in round %d", n, fails[n], round)
			}
			if !modern && round == 0 && fails[n] != 1 {
				t.Errorf("old client %d was never tried", n)
			}
		}
		if round == 0 && (count.Failed != 12 || count.Passed != 12) {
			t.Errorf("counted %d failed and %d passed, want 12 and 12", count.Failed, count.Passed)
		}
		if got := ask(addr, client(0, true)); got != "old" {
			t.Errorf("after the window closed a client got %q", got)
		}
	}
}

func TestStopsItself(t *testing.T) {
	s, c := gate(t, "")
	addr := s.Address(8443)
	done, stop := open(t, c, Window{For: time.Minute, Bet: NewBet(0.005, 1000)})
	defer stop()
	fails := 0
	for n := range 60 {
		cfg := client(n*2, false)
		for range 2 {
			if ask(addr, cfg) != "old" {
				fails++
			}
			time.Sleep(60 * time.Millisecond)
		}
	}
	count := <-done
	t.Logf("%d failures seen by clients, %+v", fails, count)
	if fails == 0 || fails > 4 || count.Failed != fails || count.Why == "the time was up" {
		t.Errorf("%d clients failed before it stopped, and it counted %d", fails, count.Failed)
	}
}

func TestClosesWhenCurvefewDies(t *testing.T) {
	s, c := gate(t, "")
	addr := s.Address(8443)
	cfg := client(0, true)
	done, stop := open(t, c, Window{For: time.Minute, Bet: NewBet(0.005, 1000)})
	for range 3 {
		ask(addr, cfg)
		time.Sleep(150 * time.Millisecond)
	}
	if got := ask(addr, cfg); got != "new" {
		t.Fatalf("a client that passed got %q", got)
	}
	stop()
	<-done
	// Open it by hand and walk away, as if the program had been killed.
	if err := c.until(t.Context(), time.Now().Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := ask(addr, cfg); got != "new" {
		t.Fatalf("while the lease holds a client got %q", got)
	}
	time.Sleep(4 * time.Second)
	if got := ask(addr, cfg); got != "old" {
		t.Errorf("after the lease ran out a client got %q", got)
	}
}

func TestProtectedAndFiller(t *testing.T) {
	// Capture what a client offers, then protect it by the key this package computes.
	a, b := net.Pipe()
	cfg := client(6, true)
	go func() { _ = tls.Client(a, cfg).Handshake() }()
	buf := make([]byte, 16<<10)
	n, _ := b.Read(buf)
	b.Close()
	shape, err := hello.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	s, c := gate(t, "", shape)
	addr := s.Address(8443)
	keys := map[string]bool{}
	var mu sync.Mutex
	done, stop := open(t, c, Window{For: time.Minute, Bet: NewBet(0.005, 1000), Tell: func(_ Count, e Event) { mu.Lock(); keys[e.Shape] = true; mu.Unlock() }})
	for range 4 {
		if got := ask(addr, cfg); got != "old" {
			t.Errorf("a protected client got %q", got)
		}
		time.Sleep(150 * time.Millisecond)
	}
	stop()
	<-done
	if len(keys) != 0 {
		t.Errorf("a protected client was tried")
	}
}

// The gate and the engine must agree on who is who, or the protected list protects nobody. Browsers add
// random filler to each message, so every program is sent twice and must look the same both times.
func TestSameFingerprint(t *testing.T) {
	s, c := gate(t, "")
	want, names := map[string]int{}, map[string]string{}
	for _, x := range clients.Lab() {
		k := ShapeKey(x.Shape)
		names[k] = x.Name
		for range 2 {
			m, err := hello.Build(x.Shape, "a.test")
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.Dial("tcp", s.Address(8443))
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = conn.Write(m.Bytes)
			_, _ = conn.Read(make([]byte, 1))
			conn.Close()
			want[k]++
		}
	}
	time.Sleep(300 * time.Millisecond)
	out, err := c.Do(t.Context(), "show events curvefew")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for line := range strings.Lines(out) {
		var e Event
		if json.Unmarshal([]byte(line), &e) == nil && e.Told != "1" && e.Shape != "" {
			got[e.Shape]++
		}
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: seen %d times, want %d", names[k], got[k], n)
		}
	}
	if len(got) != len(want) {
		t.Errorf("the gate saw %d kinds, the engine %d", len(got), len(want))
	}
	t.Logf("%d programs, %d kinds", len(clients.Lab()), len(want))
}
