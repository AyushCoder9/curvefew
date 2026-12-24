//go:build js && wasm

// The browser build. It is the same engine as the command line, plus a real TLS server that runs inside
// the tab. Every call takes and returns JSON. Nothing is sent anywhere.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"syscall/js"
	"time"

	"github.com/AyushCoder9/curvefew/internal/certs"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/live"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/proof"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

func main() {
	for name, f := range map[string]func([]byte) (any, error){
		"programs": programs, "rehearse": rehearse, "confirm": confirm, "strictest": strictest, "sign": sign, "check": check,
		"fill": fill, "ring": ringDay, "attack": attack, "damage": damage, "ssh": overSSH,
	} {
		js.Global().Get("curvefew").Set(name, js.FuncOf(func(_ js.Value, args []js.Value) any {
			out := struct {
				OK    any    `json:"ok,omitempty"`
				Error string `json:"error,omitempty"`
			}{}
			v, err := f([]byte(args[0].String()))
			if out.OK = v; err != nil {
				out.OK, out.Error = nil, err.Error()
			}
			b, _ := json.Marshal(out)
			return string(b)
		}))
	}
	js.Global().Get("curvefew").Call("ready")
	select {}
}

type program struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Family     string   `json:"family"`
	Versions   []string `json:"versions"`
	Groups     []string `json:"groups"`
	Signatures []string `json:"signatures"`
	Ciphers    []string `json:"ciphers"`
	KeysSent   []string `json:"keysSent"`
}

func programs([]byte) (any, error) {
	var out []program
	for _, c := range report.Starters() {
		p := program{ID: c.ID, Name: c.Name, Family: c.Family}
		for _, v := range c.Shape.Versions() {
			if v >= names.TLS10 {
				p.Versions = append(p.Versions, names.VersionName(v))
			}
		}
		add := func(to *[]string, list []uint16, name func(uint16) string) {
			for _, v := range list {
				if v != names.Grease {
					*to = append(*to, name(v))
				}
			}
		}
		g, _ := c.Shape.Groups()
		s, _ := c.Shape.Signatures()
		k, _ := c.Shape.KeysSent()
		add(&p.Groups, g, names.GroupName)
		add(&p.Signatures, s, names.SigName)
		add(&p.KeysSent, k, names.GroupName)
		add(&p.Ciphers, c.Shape.Ciphers, names.SuiteName)
		out = append(out, p)
	}
	return out, nil
}

type request struct {
	Before  string `json:"before"`
	After   string `json:"after"`
	Allowed int    `json:"allowed"`
	Own     bool   `json:"own"` // use the clients from the visitor's own file
}

func parse(which, text string) (nginx.Site, error) {
	sites, err := nginx.Parse(text, nginx.KindFromName)
	if err != nil {
		return nginx.Site{}, fmt.Errorf("%s: %w", which, err)
	}
	if len(sites) == 0 {
		return nginx.Site{}, fmt.Errorf("%s: no site listens with ssl", which)
	}
	return sites[len(sites)-1], nil
}

// tab runs clients through a real Go TLS server in memory and counts how often it agrees with the rules.
type tab struct{ asked, agreed int }

func (t *tab) run(s rules.Settings, cs []report.Client) error {
	g := live.GoSettings(s)
	pair, err := certs.TLS(g.Certs)
	if err != nil {
		return err
	}
	server := live.GoServer(s, pair)
	for _, c := range cs {
		got, err := live.AskGo(server, c.Shape, certs.Host)
		if err != nil {
			return err
		}
		t.asked++
		if got.OK == rules.Predict(c.Shape, &g).OK {
			t.agreed++
		}
	}
	return nil
}

func rehearse(in []byte) (any, error) {
	var q request
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	b, err := parse("Today's file", q.Before)
	if err != nil {
		return nil, err
	}
	a, err := parse("Tomorrow's file", q.After)
	if err != nil {
		return nil, err
	}
	cs := report.Starters()
	if q.Own {
		cs = town
	}
	r := report.Build(a.Name, "nginx 1.31", cs, b.Settings, a.Settings, nil, nil)
	r.Notes = a.Notes
	var shapes []*hello.Shape
	for _, c := range cs {
		shapes = append(shapes, c.Shape)
	}
	return map[string]any{"report": r, "comment": report.Markdown([]report.Report{r}), "unused": verdict.Unused(shapes, a.Settings)}, nil
}

// confirm repeats a rehearsal against the real server in the tab.
func confirm(in []byte) (any, error) {
	var q request
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	b, err1 := parse("Today's file", q.Before)
	a, err2 := parse("Tomorrow's file", q.After)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	if _, err := certs.TLS(append(b.Settings.Certs, a.Settings.Certs...)); err != nil { // not part of the timing
		return nil, err
	}
	start := time.Now()
	cs := report.Starters()
	var t tab
	if err := errors.Join(t.run(b.Settings, cs), t.run(a.Settings, cs)); err != nil {
		return nil, err
	}
	return map[string]any{"asked": t.asked, "agreed": t.agreed, "ms": time.Since(start).Milliseconds()}, nil
}

func strictest(in []byte) (any, error) {
	var q request
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	b, err := parse("The file", q.Before)
	if err != nil {
		return nil, err
	}
	cs := report.Starters()
	var shapes []*hello.Shape
	for _, c := range cs {
		shapes = append(shapes, c.Shape)
	}
	start := time.Now()
	s := verdict.Strictest(shapes, b.Settings, q.Allowed)
	took := time.Since(start)
	r := report.Build(b.Name, "nginx 1.31", cs, b.Settings, s.Settings, nil, nil)
	var versions, groups, ciphers []string
	for _, v := range s.Settings.Versions {
		versions = append(versions, names.VersionName(v))
	}
	for _, g := range s.Settings.Groups {
		groups = append(groups, names.GroupName(g))
	}
	for _, c := range s.Settings.Ciphers {
		ciphers = append(ciphers, names.SuiteName(c))
	}
	return map[string]any{"versions": versions, "groups": groups, "ciphers": ciphers, "ciphersBefore": len(b.Settings.Ciphers), "tried": s.Tried, "lost": s.Lost, "ms": took.Milliseconds(), "report": r}, nil
}

var key *proof.Key // made fresh in each tab and never saved

func sign(in []byte) (any, error) {
	var q struct {
		Settings string `json:"settings"`
		Results  any    `json:"results"`
	}
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	if key == nil {
		k, err := proof.NewKey()
		if err != nil {
			return nil, err
		}
		key = k
	}
	env, err := key.Sign("nginx.conf", []byte(q.Settings), proof.Predicate{When: time.Now().UTC().Truncate(time.Second), Tool: "curvefew in the browser", Results: q.Results})
	if err != nil {
		return nil, err
	}
	return map[string]any{"envelope": env, "public": key.Public(), "keyId": key.Public().ID()}, nil
}

func check(in []byte) (any, error) {
	var q struct {
		Envelope proof.Envelope `json:"envelope"`
		Public   proof.Public   `json:"public"`
	}
	if err := json.Unmarshal(in, &q); err != nil {
		return nil, err
	}
	return proof.Check(&q.Envelope, q.Public)
}
