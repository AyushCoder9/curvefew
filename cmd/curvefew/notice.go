package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/project"
	"github.com/AyushCoder9/curvefew/internal/rehearse"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

func cmdNotice(ctx context.Context, args []string) error {
	f := flags("notice", "Write a message you can send to the owner of each client that a change would lock out or weaken. Partner names come from curvefew.yml.")
	var c common
	c.add(f)
	day := f.String("date", "", "when the change happens, such as 2027-03-01")
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 2 {
		return errors.New("notice needs the old file and the new file")
	}
	date := "on a date we will confirm"
	if *day != "" {
		d, err := time.Parse(time.DateOnly, *day)
		if err != nil {
			return errors.New("--date must look like 2027-03-01")
		}
		date = "on " + d.Format("2 January 2006")
	}
	before, err := readConfig(plain[0])
	if err != nil {
		return err
	}
	after, err := readConfig(plain[1])
	if err != nil {
		return err
	}
	o, err := c.options(plain[1], after)
	if err != nil {
		return err
	}
	if p, err := project.Load(project.Name); err == nil && c.clients != "" {
		if err = fillClients(&o, c.clients, p.Partners, c.everyone); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	o.Before = rehearse.From(filepath.Dir(plain[0]))
	rs, err := rehearse.Run(ctx, before, after, o)
	if err != nil {
		return err
	}
	n := 0
	for _, r := range rs {
		for _, x := range r.Rows {
			if text := notice(r.Site, date, x); text != "" {
				n++
				fmt.Printf("----- %s -----\n\n%s\n", report.Clean(x.Name), text)
			}
		}
	}
	if n == 0 {
		fmt.Println("Nobody is affected, so there is nobody to write to.")
	}
	return nil
}

func notice(site, date string, x report.Row) string {
	site = report.Clean(site)
	var b strings.Builder
	switch x.Kind {
	case verdict.LockedOut:
		fmt.Fprintf(&b, "Subject: Action needed: your connection to %s stops working %s\n\nHello,\n\nWe are tightening the encryption on %s %s. One of your programs connects to it in a way that will no longer be accepted, so its connections will fail.\n\n", site, date, site, date)
	case verdict.Weaker:
		fmt.Fprintf(&b, "Subject: Your connection to %s will be less protected %s\n\nHello,\n\nWe are changing the encryption on %s %s. Your program will still connect, but with weaker protection than today.\n\n", site, date, site, date)
	default:
		return ""
	}
	fmt.Fprintf(&b, "What we see: %s\n", report.Clean(x.Name))
	if x.Reason != "" {
		fmt.Fprintf(&b, "Why: %s\n", x.Reason)
	}
	if x.Advice != "" {
		fmt.Fprintf(&b, "What to do: %s\n", x.Advice)
	}
	b.WriteString("\nPlease reply if you need help or more time.\n")
	return b.String()
}
