package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/AyushCoder9/curvefew/internal/recording"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/ring"
	"github.com/AyushCoder9/curvefew/internal/site"
)

func linkFile() (string, error) {
	dir, err := os.UserConfigDir()
	return filepath.Join(dir, "curvefew", "dashboard"), err
}

func openLink() (*site.Link, error) {
	path, err := linkFile()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("this machine is not connected to a dashboard. Get a code there, then run: curvefew connect <code>")
	}
	if err != nil {
		return nil, err
	}
	where, id, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
	address, err := site.Check(where)
	if err != nil {
		return nil, err
	}
	key, err := signingKey()
	return &site.Link{Site: address, ID: id, Key: key}, err
}

func cmdConnect(ctx context.Context, args []string) error {
	f := flags("connect", "Link this machine to a dashboard. After that, --send shares results. Without --send, nothing is sent.")
	to := f.String("site", site.Default, "the dashboard's address")
	host, _ := os.Hostname()
	host, _, _ = strings.Cut(host, ".")
	name := f.String("name", report.Clean(host), "what to call this machine on the dashboard")
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 1 {
		return errors.New("connect needs the code from your dashboard")
	}
	address, err := site.Check(*to)
	if err != nil {
		return err
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	pub := key.Public()
	l := &site.Link{Site: address, Key: key}
	var made struct {
		Watcher string `json:"watcher"`
	}
	if err := l.Post(ctx, "pair", map[string]string{"code": plain[0], "name": *name, "ed25519": pub.Ed25519, "mldsa65": pub.MLDSA65}, &made); err != nil {
		return err
	}
	path, err := linkFile()
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, []byte(address+" "+made.Watcher+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Printf("Connected to %s as %q, with key %s.\n", address, *name, pub.ID())
	fmt.Println("Add --send to record, watch, rehearse or ring start to share what they find.")
	fmt.Println("That sends kinds of client, counts, results and scrambled partner labels. It never sends addresses, site content or keys.")
	return nil
}

type sighting struct {
	Day      string `json:"day"`
	Hash     string `json:"hash"`
	Name     string `json:"name"`
	Shape    any    `json:"shape"`
	Partial  bool   `json:"partial"`
	Who      string `json:"who"`
	Seen     int    `json:"seen"`
	Finished int    `json:"finished"`
}

type batch struct {
	Batch int64      `json:"batch"`
	Rows  []sighting `json:"rows"`
}

const batchSize = 200

// nextBatch collects what the dashboard has not seen yet. Save the recording before sending it, so that a
// retry after a lost answer has the same number and the same counts, and the dashboard can ignore it.
// Call done once it has arrived.
func nextBatch(rec *recording.File, to string) (b *batch, done func()) {
	if rec.SentTo != to { // a new connection has seen nothing yet
		rec.SentTo, rec.Pending = to, 0
		for _, c := range rec.Clients {
			c.Sent, c.Sending = [2]int{}, [2]int{}
		}
	}
	if rec.Pending == 0 {
		n := 0
		for _, c := range rec.Clients {
			if c.Seen > c.Sent[0] && n < batchSize {
				c.Sending = [2]int{c.Seen, c.Finished}
				n++
			}
		}
		if n == 0 {
			return nil, nil
		}
		rec.Pending = time.Now().UnixMilli()
	}
	name := recording.Namer()
	b = &batch{Batch: rec.Pending}
	var used []*recording.Client
	for _, c := range rec.Clients {
		if c.Sending[0] == 0 {
			continue
		}
		day := c.Last
		if day == "" {
			day = time.Now().UTC().Format(time.DateOnly)
		}
		n, _ := name(c)
		var shape any = c.Shape
		if c.SSH != nil {
			shape = map[string]any{"ssh": c.SSH}
		}
		b.Rows = append(b.Rows, sighting{day, c.ID, n, shape, c.Partial, c.Who, c.Sending[0] - c.Sent[0], c.Sending[1] - c.Sent[1]})
		used = append(used, c)
	}
	return b, func() {
		rec.Pending = 0
		for _, c := range used {
			c.Sent, c.Sending = c.Sending, [2]int{}
		}
	}
}

func sendClients(ctx context.Context, rec *recording.File, path string) error {
	l, err := openLink()
	if err != nil {
		return err
	}
	n := 0
	for {
		b, done := nextBatch(rec, l.ID)
		if b == nil {
			break
		}
		if err := rec.Save(path); err != nil {
			return err
		}
		if err := l.Post(ctx, "sightings", b, nil); err != nil {
			return err
		}
		done()
		n += len(b.Rows)
		if err := rec.Save(path); err != nil {
			return err
		}
	}
	fmt.Printf("Sent %s to %s.\n", plural(n, "kind of client", "kinds of client"), l.Site)
	return nil
}

func sendRehearsal(ctx context.Context, name, settings string, rs []report.Report) error {
	l, err := openLink()
	if err != nil {
		return err
	}
	r, err := makeRecord(name, settings, rs)
	if err != nil {
		return err
	}
	rs = slices.Clone(rs)
	if err := l.Post(ctx, "rehearsals", map[string]any{"reports": rs, "record": r}, nil); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Sent to %s.\n", l.Site)
	return nil
}

// followWindow keeps the dashboard up to date about one window, and brings back a press on its stop button.
func followWindow(l *site.Link, ends time.Time, anyway bool) func(context.Context, ring.Count, bool) string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&15|0x40, b[8]&0x3f|0x80
	id := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	warned := false
	return func(ctx context.Context, c ring.Count, last bool) string {
		var out struct {
			Stop bool   `json:"stop"`
			Why  string `json:"why"`
		}
		err := l.Post(ctx, "curfews", map[string]any{"id": id, "ends": ends.UTC().Format("2006-01-02T15:04:05Z"), "closed": last, "why": c.Why,
			"known": c.Known, "tried": c.Tried, "passed": c.Passed, "failed": c.Failed, "bet": min(c.Bet, 1e300), "anyway": anyway}, &out)
		if err != nil && !warned && ctx.Err() == nil {
			warned = true
			fmt.Fprintln(os.Stderr, "curvefew: the dashboard is not getting updates:", err)
			fmt.Fprintln(os.Stderr, "The window carries on. Its stop button on the dashboard will not work, but Ctrl+C will.")
		}
		if !out.Stop {
			return ""
		}
		if out.Why = strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return -1
		}, out.Why); out.Why == "" {
			out.Why = "the dashboard said so"
		}
		return out.Why[:min(len(out.Why), 200)]
	}
}
