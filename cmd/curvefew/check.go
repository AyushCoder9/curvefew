package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/project"
	"github.com/AyushCoder9/curvefew/internal/rehearse"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/site"
)

func git(ctx context.Context, args ...string) (string, error) {
	c := exec.CommandContext(ctx, "git", args...)
	var bad strings.Builder
	c.Stderr = &bad
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %s", args[0], strings.TrimSpace(bad.String()))
	}
	return string(out), nil
}

func cmdCheck(ctx context.Context, args []string) error {
	f := flags("check", "Rehearse every config in curvefew.yml that differs from the base branch. Exits 1 when someone is locked out or weaker.")
	base := f.String("base", "origin/main", "the commit to compare with")
	rulesOnly := f.Bool("rules-only", false, "predict without starting the real server")
	out := f.String("comment", "", "write the pull request comment to this file")
	sign := f.String("sign", "", "write a signed record to this file")
	board := f.String("project", "", "in GitHub Actions: the dashboard project to send the result to")
	to := f.String("site", site.Default, "the dashboard's address")
	if _, err := parse(f, args); err != nil {
		return err
	}
	if strings.HasPrefix(*base, "-") {
		return errors.New("--base must be a commit or branch")
	}
	p, err := project.Load(project.Name)
	if errors.Is(err, os.ErrNotExist) {
		return project.ErrNone
	}
	if err != nil {
		return err
	}
	if _, err := git(ctx, "rev-parse", "--verify", *base+"^{commit}"); err != nil {
		return fmt.Errorf("cannot find %s here. In CI, check out with full history", *base)
	}
	clients, err := loadClients(p.Clients, p.Partners, false)
	if err != nil {
		return err
	}
	var all []report.Report
	var notes []string
	settings := ""
	for _, c := range p.Configs {
		now, err := readConfig(c.Path)
		if err != nil {
			return err
		}
		was, err := git(ctx, "show", *base+":./"+c.Path)
		if err != nil {
			notes = append(notes, fmt.Sprintf("%s is new, so there is nothing to compare it with.", c.Path))
			was = now
		}
		if was == now && err == nil {
			notes = append(notes, c.Path+" did not change.")
			continue
		}
		o := rehearse.Options{Family: c.Server, Image: c.Image, RulesOnly: *rulesOnly, Certs: p.Certs, Dir: ".", Clients: clients}
		if o.Family == "" {
			o.Family = rehearse.Guess(c.Path, now)
		}
		rs, err := rehearse.Run(ctx, was, now, o)
		if err != nil {
			return fmt.Errorf("%s: %w", c.Path, err)
		}
		all = append(all, rs...)
		settings += now
	}
	// A pull request can edit its own rules, so say so where the reviewer will see it.
	if now, err := os.ReadFile(project.Name); err == nil {
		if was, err := git(ctx, "show", *base+":./"+project.Name); err == nil && was != string(now) {
			notes = append(notes, "This change also edits "+project.Name+", which decides what is checked and what is let through. Read that part with care.")
		}
	}
	allowed, expired := p.Apply(all, time.Now())
	text := report.Markdown(all)
	if len(all) == 0 {
		text = "## Curvefew: nothing to rehearse\n"
	}
	list := func(title string, items []string) {
		if len(items) > 0 {
			text += "\n**" + title + "**\n\n"
			for _, i := range items {
				text += "- " + oneLine(i) + "\n"
			}
		}
	}
	list("Notes", notes)
	list("Allowed by an exception", allowed)
	list("Exceptions that have run out", expired)
	fmt.Print(text)
	for _, path := range []string{*out, os.Getenv("GITHUB_STEP_SUMMARY")} {
		if path == "" {
			continue
		}
		w, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		_, err = w.WriteString(text)
		if err := errors.Join(err, w.Close()); err != nil {
			return err
		}
	}
	if *sign != "" && len(all) > 0 {
		if err := signRecord(*sign, project.Name, settings, all); err != nil {
			return err
		}
	}
	if *board != "" && len(all) > 0 {
		address, err := site.Check(*to)
		if err == nil {
			err = site.GitHub(ctx, address, "rehearsals", map[string]any{"project": *board, "reports": all})
		}
		if err != nil { // the check itself still counts
			fmt.Fprintln(os.Stderr, "curvefew: the result was not sent:", err)
		}
	}
	if slices.ContainsFunc(all, func(r report.Report) bool { return r.Blocked }) {
		return errFound
	}
	return nil
}

// oneLine keeps text from the project file from breaking out of its list item.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.NewReplacer("<", "&lt;", "@", "@\u200b", "[", "\\[", "`", "'").Replace(s)
}
