package report

import (
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

// SSHClient is one recorded SSH program and how much traffic it stands for.
type SSHClient struct {
	ssh.Program
	Count int
}

// SSHLab turns the built-in SSH programs into clients.
func SSHLab() (out []SSHClient) {
	for _, p := range ssh.Programs() {
		out = append(out, SSHClient{Program: p})
	}
	return out
}

// SSHAsker questions a real SSH server. It returns ok=false when it could not get an answer.
type SSHAsker func(c *ssh.Shape) (rules.Outcome, bool)

// BuildSSH rehearses every SSH client. Askers may be nil, and then the fast rules decide.
func BuildSSH(site, server string, cs []SSHClient, before, after ssh.Settings, askBefore, askAfter SSHAsker) Report {
	r := Report{Site: site, Server: server, Counts: map[verdict.Kind]int{}, Notes: after.Notes}
	var results []verdict.Result
	for _, c := range cs {
		row := Row{ID: c.Shape.ID(), Name: c.Name, Family: c.Family, Count: c.Count, Evidence: Predicted}
		b, a := ssh.Predict(c.Shape, &before), ssh.Predict(c.Shape, &after)
		if askBefore != nil && askAfter != nil {
			rb, ok1 := askBefore(c.Shape)
			ra, ok2 := askAfter(c.Shape)
			if ok1 && ok2 {
				if row.Evidence = Rehearsed; ra != a {
					row.Surprise = "The quick prediction said something else. This is the real server's answer."
				}
				b, a = rb, ra
			}
		}
		v := ssh.Judge(b, a)
		row.Kind, row.Losses, row.Before, row.After, row.Reason = v.Kind, v.Losses, b, a, ssh.Reason(v)
		if v.Kind == verdict.LockedOut {
			row.Advice, row.Fix = ssh.Advice(a), ssh.Fix(c.Shape, after)
		}
		results = append(results, v)
		r.Counts[v.Kind]++
		r.Rows = append(r.Rows, row)
	}
	r.finish(results)
	return r
}
