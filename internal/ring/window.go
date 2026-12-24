package ring

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Control talks to HAProxy's control socket.
type Control struct{ addr string }

// NewControl takes a socket path or an address.
func NewControl(addr string) Control { return Control{addr} }

func (c Control) dial(ctx context.Context) (net.Conn, error) {
	network := "tcp"
	if strings.HasPrefix(c.addr, "/") {
		network = "unix"
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, strings.TrimPrefix(c.addr, "ipv4@"))
	if err != nil {
		return nil, fmt.Errorf("cannot reach HAProxy at %s: %w", c.addr, err)
	}
	return conn, nil
}

// Do sends one command and returns the reply.
func (c Control) Do(ctx context.Context, command string) (string, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, command+"\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	return strings.TrimSpace(string(b)), err
}

func (c Control) until(ctx context.Context, t time.Time) error {
	return c.quiet(ctx, fmt.Sprintf("experimental-mode on; set var proc.until int(%d)", t.Unix()))
}

// quiet runs a command that says nothing when it works.
func (c Control) quiet(ctx context.Context, command string) error {
	out, err := c.Do(ctx, command)
	if err == nil && out != "" {
		err = fmt.Errorf("HAProxy refused a command: %s", out)
	}
	return err
}

// Close ends any window at once.
func (c Control) Close(ctx context.Context) error { return c.until(ctx, time.Unix(0, 0)) }

func (c Control) state(ctx context.Context, who string, state int) error {
	return c.quiet(ctx, fmt.Sprintf("set table clients key %s data.gpt0 %d", who, state))
}

// Status is what HAProxy knows right now.
type Status struct {
	Open                 bool
	Ready, Tried, Passed int
}

// Status counts the clients in each state.
func (c Control) Status(ctx context.Context) (s Status, err error) {
	out, err := c.Do(ctx, "get var proc.until")
	if err != nil {
		return s, err
	}
	_, v, _ := strings.Cut(out, "value=<")
	until, err := strconv.ParseInt(strings.TrimSuffix(v, ">"), 10, 64)
	if err != nil {
		return s, fmt.Errorf("this HAProxy is not running a Curvefew config: %s", out)
	}
	s.Open = time.Now().Unix() < until
	for state, n := range map[int]*int{StateReady: &s.Ready, StateTried: &s.Tried, StatePassed: &s.Passed} {
		conn, err := c.dial(ctx)
		if err != nil {
			return s, err
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		_, _ = fmt.Fprintf(conn, "show table clients data.gpt0 eq %d\n", state)
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			if strings.Contains(sc.Text(), " key=") {
				*n++
			}
		}
		err = sc.Err()
		conn.Close()
		if err != nil {
			return s, err
		}
	}
	return s, nil
}

// Event is how one connection ended.
type Event struct {
	Way    string `json:"way"`    // old for the old settings, try for a first try, new for a client that passed
	Result string `json:"result"` // worked, failed, or open when it ended without saying
	State  int    `json:"state"`  // what HAProxy knew about the client when it connected
	Told   string `json:"told"`   // set when the script already reported this connection
	Who    string `json:"who"`
	Shape  string `json:"shape"`
}

// Count is the running total of a window.
type Count struct {
	Opened     time.Time      `json:"opened"`
	Closed     time.Time      `json:"closed"`
	Why        string         `json:"why"`
	Known      int            `json:"known"` // clients seen to work on the old settings
	Tried      int            `json:"tried"`
	Passed     int            `json:"passed"`
	Failed     int            `json:"failed"`
	FailShapes map[string]int `json:"failedShapes"`
	PassShapes map[string]int `json:"passedShapes"`
	Bet        float64        `json:"bet"`
}

// Window options.
type Window struct {
	For     time.Duration
	Warm    time.Duration // how long to only watch first
	Bet     *Bet
	MaxFail int // stop at this many failures whatever the bet says. 0 means no limit
	Tell    func(Count, Event)
	// Follow reports progress somewhere every few seconds, and once at the end with last set. If it returns
	// true, the window closes. It runs beside the window, so a slow or broken site never holds it up.
	Follow func(ctx context.Context, c Count, last bool) (stop bool)
}

// Run opens a window and closes it when the time is up, when too many clients fail, or when ctx ends.
func (c Control) Run(ctx context.Context, w Window) (count Count, err error) {
	count = Count{Opened: time.Now(), FailShapes: map[string]int{}, PassShapes: map[string]int{}}
	live, stop := context.WithCancel(ctx)
	defer stop()
	conn, err := c.dial(live)
	if err != nil {
		return count, err
	}
	context.AfterFunc(live, func() { conn.Close() })
	if _, err := io.WriteString(conn, "show events curvefew -w -n\n"); err != nil {
		return count, err
	}
	events := make(chan Event, 1024)
	lost := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 0, 4096), 64<<10)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil && len(e.Who) == 64 && e.Told != "1" {
				events <- e
			}
		}
		lost <- errors.Join(errors.New("HAProxy's event stream ended"), sc.Err())
	}()

	// Whatever happens, close the window on the way out. If even this program dies, the lease runs out.
	opened := false
	defer func() {
		if opened {
			ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			err = errors.Join(err, c.Close(ctx))
		}
		count.Closed = time.Now()
		count.Bet = w.Bet.Worth()
		if w.Follow != nil {
			ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			w.Follow(ctx, count, true)
		}
	}()

	known, tried := map[string]bool{}, map[string]bool{}
	mark := func(who string, state int) {
		// A lost update only means this client keeps the old settings, so carry on, but say so at the end.
		if e := c.state(live, who, state); e != nil && live.Err() == nil {
			err = e
		}
	}
	start := time.Now()
	halt := make(chan struct{}, 1)
	var following atomic.Bool
	follow := func() {
		if w.Follow == nil || !following.CompareAndSwap(false, true) {
			return
		}
		now := count
		now.Bet, now.FailShapes, now.PassShapes = w.Bet.Worth(), nil, nil
		go func() {
			defer following.Store(false)
			if w.Follow(live, now, false) {
				select {
				case halt <- struct{}{}:
				default:
				}
			}
		}()
	}
	follow()
	tick := time.NewTicker(Lease * time.Second / 3)
	defer tick.Stop()
	open := func() error {
		if time.Since(start) < w.Warm {
			return nil
		}
		opened = true
		return c.until(live, time.Now().Add(Lease*time.Second))
	}
	if err := open(); err != nil {
		return count, err
	}
	end := time.After(w.Warm + w.For)
	warm := time.After(w.Warm)
	for {
		select {
		case <-ctx.Done():
			count.Why = "stopped by hand"
			return count, err
		case <-end:
			count.Why = "the time was up"
			return count, err
		case err := <-lost:
			count.Why = "lost contact with HAProxy"
			return count, err
		case <-warm:
			if err := open(); err != nil {
				return count, err
			}
		case <-halt:
			count.Why = "someone pressed stop on the dashboard"
			return count, err
		case <-tick.C:
			follow()
			if err := open(); err != nil {
				count.Why = "lost contact with HAProxy"
				return count, err
			}
		case e := <-events:
			switch {
			case e.Way == "new" && e.Result == "failed":
				mark(e.Who, StateTried) // it passed before, but send it back all the same
			case e.Way == "old" && e.State == StateNew && e.Result == "worked" && !known[e.Who]:
				known[e.Who] = true
				count.Known++
				mark(e.Who, StateReady)
			case e.Way == "try" && !tried[e.Who]:
				tried[e.Who] = true
				count.Tried++
				bad := e.Result != "worked"
				if bad {
					count.Failed++
					count.FailShapes[e.Shape]++
				} else {
					count.Passed++
					count.PassShapes[e.Shape]++
					mark(e.Who, StatePassed)
				}
				enough := w.Bet.Add(bad)
				if w.Tell != nil {
					w.Tell(count, e)
				}
				if enough {
					count.Why = "more clients failed than is normal"
					return count, err
				}
				if w.MaxFail > 0 && count.Failed >= w.MaxFail {
					count.Why = fmt.Sprintf("%d clients failed", count.Failed)
					return count, err
				}
			}
		}
	}
}
