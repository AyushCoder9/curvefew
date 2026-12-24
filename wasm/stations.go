//go:build js && wasm

package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand"
	"slices"

	"github.com/AyushCoder9/curvefew/internal/capture"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/intake"
	"github.com/AyushCoder9/curvefew/internal/recording"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/ring"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

var town []report.Client // from the visitor's own file. It lives in this tab only

type kind struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// fill reads a server log or a packet capture.
func fill(in []byte) (any, error) {
	var file []byte
	if err := json.Unmarshal(in, &file); err != nil {
		return nil, err
	}
	rec := recording.New()
	out := map[string]any{}
	if len(file) > 4 && slices.Contains([]string{"\xd4\xc3\xb2\xa1", "\xa1\xb2\xc3\xd4", "\x4d\x3c\xb2\xa1", "\xa1\xb2\x3c\x4d", "\x0a\x0d\x0d\x0a"}, string(file[:4])) {
		n := 0
		packets, err := capture.File(bytes.NewReader(file), capture.NewTracker(nil, func(s capture.Seen) {
			n++
			rec.Add(s.Shape, "", s.Finished, false, s.When)
		}))
		if err != nil {
			return nil, err
		}
		out["packets"], out["connections"] = packets, n
	} else {
		key := make([]byte, 32)
		rand.Read(key)
		res, err := intake.Log(bufio.NewReader(bytes.NewReader(file)), rec, key)
		if err != nil {
			return nil, err
		}
		out["lines"], out["connections"] = res.Lines, res.Used
	}
	list, skipped := rec.Report(nil, false)
	if len(list) == 0 {
		if skipped > 0 {
			return nil, errors.New("this file has clients, but none of them finished a connection")
		}
		return nil, errors.New("this file has no clients Curvefew can read. It needs a Wireshark capture, or a log with Curvefew’s line in it")
	}
	town = list
	var kinds []kind
	for _, c := range list {
		kinds = append(kinds, kind{report.Clean(c.Name), c.Count})
	}
	slices.SortStableFunc(kinds, func(a, b kind) int { return b.Count - a.Count })
	out["kinds"], out["skipped"] = kinds, skipped
	return out, nil
}

type try struct {
	Minute  float64 `json:"m"`
	Program int     `json:"p"`
	OK      bool    `json:"ok"`
	Bet     float64 `json:"bet"`
}

// ringDay plays one day. Each program has a few dozen clients that come back through the day. Each client
// gets one try after it has been seen to work, and the same stop rule as the real gate watches the results.
func ringDay(in []byte) (any, error) {
	var q request
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	b, err1 := parse("Today's file", q.Before)
	a, err2 := parse("Tomorrow's file", q.After)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	const perProgram, visits, noise, normal = 24, 30, 0.002, 0.005
	r := mrand.New(mrand.NewSource(int64(q.Allowed)))
	type visit struct {
		minute  float64
		who, at int
	}
	var day []visit
	cs := report.Starters()
	var works []bool
	var names []string
	for i, c := range cs {
		names = append(names, c.Name)
		works = append(works, rules.Predict(c.Shape, &a.Settings).OK)
		if !rules.Predict(c.Shape, &b.Settings).OK {
			continue
		}
		for k := range perProgram {
			for range visits {
				day = append(day, visit{r.Float64() * 1440, i*perProgram + k, i})
			}
		}
	}
	slices.SortFunc(day, func(x, y visit) int {
		if x.minute < y.minute {
			return -1
		}
		return 1
	})
	const opens = 60 // the first hour only watches
	bet := ring.NewBet(normal, 1000)
	state := map[int]int{}
	var tries []try
	closed, allAtOnce := 0.0, 0
	for _, v := range day {
		ok := works[v.at] && r.Float64() >= noise
		if v.minute >= opens && !works[v.at] {
			allAtOnce++
		}
		switch {
		case state[v.who] == ring.StateNew:
			state[v.who] = ring.StateReady
		case state[v.who] == ring.StateReady && v.minute >= opens && closed == 0:
			state[v.who] = ring.StateTried
			stop := bet.Add(!ok)
			tries = append(tries, try{v.minute, v.at, ok, bet.Worth()})
			if stop {
				closed = v.minute
			}
		}
	}
	return map[string]any{"programs": names, "tries": tries, "closed": closed, "allAtOnce": allAtOnce, "clients": len(state), "opens": opens}, nil
}

// attack rehearses a change for one old client that has chosen its own name.
func attack(in []byte) (any, error) {
	var q struct {
		request
		Name string `json:"name"`
	}
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	b, err1 := parse("Today's file", q.Before)
	a, err2 := parse("Tomorrow's file", q.After)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	cs := slices.DeleteFunc(report.Starters(), func(c report.Client) bool {
		return rules.Predict(c.Shape, &a.Settings).OK || !rules.Predict(c.Shape, &b.Settings).OK
	})
	if len(cs) == 0 {
		return nil, errors.New("this change breaks nobody")
	}
	cs = cs[:1]
	cs[0].Name = q.Name
	r := report.Build(a.Name, "nginx 1.31", cs, b.Settings, a.Settings, nil, nil)
	return map[string]any{"comment": report.Markdown([]report.Report{r}), "blocked": r.Blocked, "shown": report.Clean(q.Name), "lockedOut": r.Counts[verdict.LockedOut]}, nil
}

// damage breaks real opening messages in random ways and hands them to the reader.
func damage([]byte) (any, error) {
	var seed [8]byte
	rand.Read(seed[:])
	n := int64(0)
	for _, x := range seed {
		n = n<<8 | int64(x)
	}
	r := mrand.New(mrand.NewSource(n))
	cs := report.Starters()
	const total = 5000
	refused, read := 0, 0
	sample := ""
	for i := range total {
		m, err := hello.Build(cs[r.Intn(len(cs))].Shape, "a.test")
		if err != nil {
			return nil, err
		}
		x := bytes.Clone(m.Bytes)
		for range 1 + r.Intn(6) {
			switch at := r.Intn(len(x)); r.Intn(4) {
			case 0:
				x[at] = byte(r.Intn(256))
			case 1:
				x = x[:at+1]
			case 2:
				x = append(x[:at], append(bytes.Repeat([]byte{0xff}, r.Intn(40)), x[at:]...)...)
			case 3:
				x[at], x[r.Intn(len(x))] = 0xff, 0
			}
		}
		if i == 0 {
			sample = base64.StdEncoding.EncodeToString(x[:min(len(x), 48)])
		}
		if s, err := hello.Parse(x); err != nil {
			refused++
		} else {
			read++
			rules.Predict(s, &rules.Settings{Family: rules.NGINX})
		}
	}
	return map[string]any{"total": total, "refused": refused, "read": read, "sample": sample}, nil
}

// overSSH rehearses an sshd_config.
func overSSH(in []byte) (any, error) {
	var q request
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	b, err := ssh.Read(q.Before, "", nil)
	if err != nil {
		return nil, fmt.Errorf("Today's file: %w", err)
	}
	a, err := ssh.Read(q.After, "", nil)
	if err != nil {
		return nil, fmt.Errorf("Tomorrow's file: %w", err)
	}
	r := report.BuildSSH("SSH on port "+a.Port, "OpenSSH 10.3", report.SSHLab(), *b, *a, nil, nil)
	return map[string]any{"report": r, "comment": report.Markdown([]report.Report{r}), "unused": nil}, nil
}
