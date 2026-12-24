// Package rehearse runs a whole rehearsal: read both files, start both servers, ask every client.
package rehearse

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AyushCoder9/curvefew/internal/aws"
	"github.com/AyushCoder9/curvefew/internal/box"
	"github.com/AyushCoder9/curvefew/internal/caddy"
	"github.com/AyushCoder9/curvefew/internal/certs"
	"github.com/AyushCoder9/curvefew/internal/envoy"
	"github.com/AyushCoder9/curvefew/internal/haproxy"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/live"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

// Options for a rehearsal.
type Options struct {
	Family    string            // nginx, haproxy, envoy, caddy or ssh. Empty means guess from the text
	Image     string            // the server version to run, as a Docker image
	RulesOnly bool              // skip the real server
	Certs     map[string]string // certificate path to kind, for files we cannot read
	Dir       string            // where relative certificate paths start
	Clients   []report.Client
	SSH       []report.SSHClient
	Before    nginx.Include // finds the files the old and the new config include. Nil means they are not read
	After     nginx.Include
}

// Families are the servers we know.
var Families = []string{rules.NGINX, rules.HAProxy, rules.Envoy, rules.Caddy, rules.SSH, rules.AWS}

var sshText = regexp.MustCompile(`(?im)^[ \t]*(kexalgorithms|hostkeyalgorithms|hostkey|permitrootlogin|authorizedkeysfile)[ \t=]`)

// Guess tells which server a config is for.
func Guess(name, text string) string {
	base := strings.ToLower(filepath.Base(name))
	switch {
	case strings.Contains(base, "sshd"):
		return rules.SSH
	case strings.Contains(base, "caddy"):
		return rules.Caddy
	case strings.Contains(base, "haproxy"):
		return rules.HAProxy
	case strings.Contains(base, "envoy"):
		return rules.Envoy
	case strings.Contains(base, "nginx"):
		return rules.NGINX
	case aws.Name.MatchString(text):
		return rules.AWS
	case sshText.MatchString(text):
		return rules.SSH
	case strings.Contains(text, "static_resources"):
		return rules.Envoy
	case strings.Contains(text, "\n  bind ") || strings.Contains(text, "\n    bind ") || strings.Contains(text, "ssl-default-bind"):
		return rules.HAProxy
	}
	return rules.NGINX
}

// Kind finds a certificate's key type: from the options, from the file, then from its name.
func (o Options) Kind(path string) (string, error) {
	if k := o.Certs[path]; k != "" {
		if !slices.Contains(rules.CertKinds, k) {
			return "", fmt.Errorf("unknown certificate kind %q. Use one of %s", k, strings.Join(rules.CertKinds, ", "))
		}
		return k, nil
	}
	file := path
	if !filepath.IsAbs(file) {
		file = filepath.Join(o.Dir, file)
	}
	if b, err := readPublic(file); err == nil {
		if k, err := certs.Kind(b); err == nil {
			return k, nil
		}
	}
	if k, err := nginx.KindFromName(path); err == nil {
		return k, nil
	}
	return "", fmt.Errorf("cannot tell the key type of %s. Say it with --cert %s=p384", path, path)
}

// readPublic loads only the certificate part of a file. Private keys are dropped straight away.
func readPublic(file string) ([]byte, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if st.IsDir() || st.Size() > 1<<20 {
		return nil, errors.New("not a certificate file")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		var p *pem.Block
		if p, b = pem.Decode(b); p == nil {
			return out, nil
		}
		if p.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(p)...)
		}
	}
}

// Parse reads a config of any supported server but SSH.
func (o Options) Parse(text string) ([]nginx.Site, error) { return o.parse(text, o.After) }

func (o Options) parse(text string, include nginx.Include) ([]nginx.Site, error) {
	var sites []nginx.Site
	var err error
	switch o.Family {
	case rules.HAProxy:
		sites, err = haproxy.Parse(text, o.Kind)
	case rules.Envoy:
		sites, err = envoy.Parse(text, o.Kind)
	case rules.Caddy:
		sites, err = caddy.Parse(text, o.Kind, include)
	case rules.AWS:
		sites, err = aws.Parse(text, o.Kind)
	case rules.SSH:
		return nil, errors.New("this does not work for SSH")
	default:
		sites, err = nginx.ParseWith(text, o.Kind, include)
	}
	if err == nil && len(sites) == 0 {
		err = errors.New("no site in this file terminates TLS")
	}
	return sites, err
}

type running struct {
	s     *box.Server
	port  []int
	host  []string
	sites []nginx.Site
}

const firstPort = 8100

func (o Options) start(ctx context.Context, sites []nginx.Site) (*running, error) {
	r := &running{sites: sites}
	var text string
	switch o.Family {
	case rules.HAProxy, rules.Envoy, rules.Caddy:
		switch o.Family {
		case rules.HAProxy:
			text, _ = haproxy.Render(sites, firstPort)
		case rules.Envoy:
			text, _ = envoy.Render(sites, firstPort)
		default:
			text = caddy.Render(sites, firstPort, certs.Host)
		}
		for i := range sites {
			r.port, r.host = append(r.port, firstPort+i), append(r.host, certs.Host)
		}
	default:
		var ports map[string]int
		text, ports = nginx.Render(sites, firstPort)
		for i, s := range sites {
			r.port, r.host = append(r.port, ports[s.Listen[0]]), append(r.host, nginx.BoxName(i))
		}
	}
	open := slices.Clone(r.port)
	slices.Sort(open)
	open = slices.Compact(open)
	s, err := box.Serve(ctx, o.Family, o.Image, text, open)
	if err != nil {
		return nil, err
	}
	r.s = s
	return r, nil
}

func (r *running) ask(ctx context.Context, site int, c *hello.Shape) (rules.Outcome, bool) {
	conn, err := r.s.Dial(ctx, r.port[site])
	if err != nil {
		return rules.Outcome{}, false
	}
	out, err := live.Ask(conn, c, r.host[site])
	return out, err == nil
}

// Run compares two versions of a config. Sites are matched by name and port.
func Run(ctx context.Context, before, after string, o Options) ([]report.Report, error) {
	if o.Family == rules.SSH {
		return o.runSSH(ctx, before, after)
	}
	if o.Family == rules.AWS { // nobody but AWS can run these
		o.RulesOnly = true
	}
	was, err := o.parse(before, o.Before)
	if err != nil {
		return nil, fmt.Errorf("the old file: %w", err)
	}
	now, err := o.parse(after, o.After)
	if err != nil {
		return nil, fmt.Errorf("the new file: %w", err)
	}
	var a, b *running
	if !o.RulesOnly {
		var wg sync.WaitGroup
		var e1, e2 error
		wg.Go(func() { a, e1 = o.start(ctx, was) })
		wg.Go(func() { b, e2 = o.start(ctx, now) })
		wg.Wait()
		for _, r := range []*running{a, b} {
			if r != nil {
				defer r.s.Close()
			}
		}
		if err := errors.Join(e1, e2); err != nil {
			if errors.Is(err, box.ErrNoDocker) {
				return nil, box.ErrNoDocker
			}
			return nil, err
		}
	}
	server := o.server()
	var out []report.Report
	for i, n := range now {
		j := slices.IndexFunc(was, func(w nginx.Site) bool { return w.Name == n.Name && w.Listen[0] == n.Listen[0] })
		if j < 0 {
			j = slices.IndexFunc(was, func(w nginx.Site) bool { return w.Name == n.Name })
		}
		old, fresh := n.Settings, j < 0
		if !fresh {
			old = was[j].Settings
		}
		var x, y report.Asker
		if a != nil && b != nil {
			after := once(ctx, o.Clients, func(c *hello.Shape) (rules.Outcome, bool) { return b.ask(ctx, i, c) })
			y = after
			x = after // a new site has no yesterday
			if !fresh {
				x = once(ctx, o.Clients, func(c *hello.Shape) (rules.Outcome, bool) { return a.ask(ctx, j, c) })
			}
		}
		r := report.Build(n.Name, server, o.Clients, old, n.Settings, x, y)
		r.Notes = n.Notes
		if fresh {
			r.Headline = "This site is new, so there is nothing to compare it with."
		}
		out = append(out, r)
	}
	for _, w := range was {
		if !slices.ContainsFunc(now, func(n nginx.Site) bool { return n.Name == w.Name }) {
			out = append(out, report.Report{Site: w.Name, Server: server, Headline: "This site is gone. Everyone who used it is locked out.", Blocked: true})
		}
	}
	return out, nil
}

func (o Options) server() string {
	if o.Image != "" {
		return o.Image
	}
	if o.Family == rules.SSH {
		return "OpenSSH"
	}
	return o.Family
}

func (o Options) runSSH(ctx context.Context, before, after string) ([]report.Report, error) {
	was, err := ssh.Read(before, o.Image, o.Before)
	if err != nil {
		return nil, fmt.Errorf("the old file: %w", err)
	}
	now, err := ssh.Read(after, o.Image, o.After)
	if err != nil {
		return nil, fmt.Errorf("the new file: %w", err)
	}
	var x, y report.SSHAsker
	if !o.RulesOnly {
		var s [2]*box.Server
		var bad [2]error
		var wg sync.WaitGroup
		for i, settings := range []*ssh.Settings{was, now} {
			wg.Go(func() {
				s[i], bad[i] = box.Serve(ctx, rules.SSH, o.Image, settings.Render(firstPort), []int{firstPort})
			})
		}
		wg.Wait()
		for _, x := range s {
			if x != nil {
				defer x.Close()
			}
		}
		if err := errors.Join(bad[:]...); err != nil {
			if errors.Is(err, box.ErrNoDocker) {
				return nil, box.ErrNoDocker
			}
			return nil, err
		}
		ask := func(s *box.Server) report.SSHAsker {
			got := map[string]rules.Outcome{}
			var mu sync.Mutex
			var wg sync.WaitGroup
			limit := make(chan struct{}, 16)
			for _, c := range o.SSH {
				wg.Go(func() {
					limit <- struct{}{}
					defer func() { <-limit }()
					for range 3 {
						if conn, err := s.Dial(ctx, firstPort); err == nil {
							if a, err := ssh.Ask(conn, c.Shape); err == nil {
								mu.Lock()
								got[c.Shape.ID()] = a
								mu.Unlock()
								return
							}
						}
						time.Sleep(50 * time.Millisecond)
					}
				})
			}
			wg.Wait()
			return func(c *ssh.Shape) (rules.Outcome, bool) { a, ok := got[c.ID()]; return a, ok }
		}
		x, y = ask(s[0]), ask(s[1])
	}
	return []report.Report{report.BuildSSH("SSH on port "+now.Port, o.server(), o.SSH, *was, *now, x, y)}, nil
}

// once asks every distinct client in parallel and remembers the answers.
func once(ctx context.Context, cs []report.Client, ask report.Asker) report.Asker {
	type answer struct {
		o  rules.Outcome
		ok bool
	}
	got := map[string]answer{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	limit := make(chan struct{}, 24)
	seen := map[string]bool{}
	for _, c := range cs {
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		wg.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			var a answer
			for range 3 {
				if a.o, a.ok = ask(c.Shape); a.ok || ctx.Err() != nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			mu.Lock()
			got[c.ID] = a
			mu.Unlock()
		})
	}
	wg.Wait()
	return func(c *hello.Shape) (rules.Outcome, bool) { a := got[c.ID()]; return a.o, a.ok }
}
