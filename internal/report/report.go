// Package report puts a whole rehearsal together: every client, both servers, reasons and fixes.
// The command line, the pull request check, the browser demo and the signed record all use it.
package report

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

// Evidence says how a verdict was reached.
type Evidence string

const (
	Predicted Evidence = "predicted" // fast rules only
	Rehearsed Evidence = "rehearsed" // a real server answered
	Live      Evidence = "seen live" // the client got through a real live window
)

// SeenLive raises the evidence for clients that a live window on the same settings let through.
func SeenLive(rs []Report, passed func(*hello.Shape) bool, cs []Client) {
	seen := map[string]bool{}
	for _, c := range cs {
		seen[c.ID] = passed(c.Shape)
	}
	for _, r := range rs {
		for i := range r.Rows {
			if seen[r.Rows[i].ID] && r.Rows[i].After.OK {
				r.Rows[i].Evidence = Live
			}
		}
	}
}

// Client is one recorded program and how much traffic it stands for.
type Client struct {
	ID     string
	Name   string
	Family string
	Count  int
	Shape  *hello.Shape
}

// Row is the verdict for one client.
type Row struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Family   string           `json:"family,omitempty"`
	Count    int              `json:"count,omitempty"`
	Kind     verdict.Kind     `json:"kind"`
	Losses   []verdict.Loss   `json:"losses,omitempty"`
	Before   rules.Outcome    `json:"before"`
	After    rules.Outcome    `json:"after"`
	Evidence Evidence         `json:"evidence"`
	Reason   string           `json:"reason,omitempty"`
	Fix      []verdict.Change `json:"fix,omitempty"`
	Advice   string           `json:"advice,omitempty"`
	Surprise string           `json:"surprise,omitempty"` // the rules and the real server disagreed
}

// Report is the result for one site.
type Report struct {
	Site     string               `json:"site"`
	Server   string               `json:"server"`
	Headline string               `json:"headline"`
	Counts   map[verdict.Kind]int `json:"counts"`
	Rows     []Row                `json:"rows"`
	Notes    []nginx.Note         `json:"notes,omitempty"`
	Blocked  bool                 `json:"blocked"` // someone is locked out or weaker
}

// Asker questions a real server. It returns ok=false when it could not get an answer.
type Asker func(c *hello.Shape) (rules.Outcome, bool)

// Lab turns the built-in programs into clients.
func Lab() []Client { return from(clients.Lab()) }

// Starters is the short list the demo uses.
func Starters() []Client { return from(clients.Starters()) }

func from(list []clients.Client) []Client {
	var out []Client
	for _, c := range list {
		out = append(out, Client{ID: c.ID, Name: c.Name, Family: c.Family, Shape: c.Shape})
	}
	return out
}

// Build rehearses every client. Askers may be nil, and then the fast rules decide.
func Build(site string, server string, cs []Client, before, after rules.Settings, askBefore, askAfter Asker) Report {
	r := Report{Site: site, Server: server, Counts: map[verdict.Kind]int{}}
	var results []verdict.Result
	for _, c := range cs {
		row := Row{ID: c.ID, Name: c.Name, Family: c.Family, Count: c.Count, Evidence: Predicted}
		b, a := rules.Predict(c.Shape, &before), rules.Predict(c.Shape, &after)
		if askBefore != nil && askAfter != nil {
			rb, ok1 := askBefore(c.Shape)
			ra, ok2 := askAfter(c.Shape)
			if ok1 && ok2 {
				row.Evidence = Rehearsed
				b, _ = settle(b, rb)
				var differs bool
				if a, differs = settle(a, ra); differs {
					row.Surprise = "The quick prediction said something else. This is the real server's answer."
				}
			}
		}
		v := verdict.Judge(b, a)
		row.Kind, row.Losses, row.Before, row.After = v.Kind, v.Losses, b, a
		if v.Kind == verdict.LockedOut {
			row.Reason, row.Advice = verdict.Reason(a), verdict.Advice(a)
			row.Fix = verdict.Fix(c.Shape, after)
		}
		if v.Kind == verdict.Weaker {
			row.Reason = lossText(v)
		}
		if v.Kind == verdict.ExtraTrip {
			row.Reason = "The server asks it to try again with a different key. Most programs handle this, and a few old devices do not."
		}
		results = append(results, v)
		r.Counts[v.Kind]++
		r.Rows = append(r.Rows, row)
	}
	r.finish(results)
	return r
}

func (r *Report) finish(results []verdict.Result) {
	slices.SortStableFunc(r.Rows, func(x, y Row) int {
		return cmp.Or(rank(x.Kind)-rank(y.Kind), y.Count-x.Count)
	})
	r.Headline = verdict.Headline(results)
	r.Blocked = r.Counts[verdict.LockedOut]+r.Counts[verdict.Weaker] > 0
}

// settle takes the real answer, and borrows from the prediction only what the wire does not show.
func settle(predicted, real rules.Outcome) (rules.Outcome, bool) {
	differs := predicted.OK != real.OK
	if !differs {
		if real.OK {
			real.Cert = predicted.Cert
		} else {
			real.Why, real.Version = predicted.Why, predicted.Version
		}
	}
	return real, differs
}

func rank(k verdict.Kind) int {
	return slices.Index([]verdict.Kind{verdict.LockedOut, verdict.Weaker, verdict.ExtraTrip, verdict.Unknown, verdict.StillOut, verdict.Fine}, k)
}

func lossText(v verdict.Result) string {
	b, a := v.Before, v.After
	switch v.Losses[0] {
	case verdict.LossPQ:
		return fmt.Sprintf("Key exchange drops from %s to %s, which a future quantum computer could break.", names.GroupName(b.Group), exchange(a))
	case verdict.LossForward:
		return "It loses forward secrecy, so a stolen key would open old recordings."
	case verdict.LossVersion:
		return fmt.Sprintf("It drops from %s to %s.", names.VersionName(b.Version), names.VersionName(a.Version))
	case verdict.LossCipher:
		return fmt.Sprintf("Its cipher drops from %s to %s.", names.SuiteName(b.Cipher), names.SuiteName(a.Cipher))
	}
	return fmt.Sprintf("The certificate key drops from %s to %s.", verdict.CertName(b.Cert), verdict.CertName(a.Cert))
}

func exchange(o rules.Outcome) string {
	if o.Group == 0 {
		return "RSA"
	}
	return names.GroupName(o.Group)
}
