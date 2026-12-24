// Package haproxy reads the TLS settings of an HAProxy config.
package haproxy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

type bind struct {
	name                      string
	port                      string
	line                      int
	min, max                  uint16
	ciphers, suites13, curves string
	clientOrder               bool
	certs                     []string
	notes                     []nginx.Note
}

const defaultCiphers = "DEFAULT"

func words(line string) []string {
	var out []string
	var b strings.Builder
	quote, any := byte(0), false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote == 0 && c == '#':
			i = len(line)
		case c == '\\' && quote != '\'' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
			any = true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote, any = c, true
		case c == ' ' || c == '\t' || c == '\r':
			if any {
				out = append(out, b.String())
				b.Reset()
				any = false
			}
		default:
			b.WriteByte(c)
			any = true
		}
	}
	if any {
		out = append(out, b.String())
	}
	return out
}

// Parse returns one site per TLS bind line.
func Parse(text string, kind nginx.CertKind) ([]nginx.Site, error) {
	if len(text) > nginx.MaxFile {
		return nil, fmt.Errorf("the file is too large")
	}
	global := bind{min: names.TLS12, max: names.TLS13}
	section, name := "", ""
	var binds []bind
	for i, l := range strings.Split(text, "\n") {
		w := words(l)
		if len(w) == 0 {
			continue
		}
		switch w[0] {
		case "global", "defaults", "frontend", "backend", "listen", "peers", "resolvers", "userlist", "cache", "program", "ring", "http-errors", "crt-store", "acme":
			section, name = w[0], ""
			if len(w) > 1 {
				name = w[1]
			}
			continue
		}
		if section == "global" && len(w) > 1 {
			switch w[0] {
			case "ssl-default-bind-ciphers":
				global.ciphers = w[1]
			case "ssl-default-bind-ciphersuites":
				global.suites13 = w[1]
			case "ssl-default-bind-curves":
				global.curves = w[1]
			case "ssl-default-bind-options":
				if err := global.options(w[1:], i+1); err != nil {
					return nil, err
				}
			}
			continue
		}
		if w[0] != "bind" || len(w) < 2 || !slices.Contains(w, "ssl") {
			continue
		}
		b := global
		b.name, b.line = name, i+1
		b.port = w[1][strings.LastIndexByte(w[1], ':')+1:]
		for j := 2; j < len(w); j++ {
			next := ""
			if j+1 < len(w) {
				next = w[j+1]
			}
			switch w[j] {
			case "crt":
				b.certs = append(b.certs, next)
				j++
			case "ciphers":
				b.ciphers = next
				j++
			case "ciphersuites":
				b.suites13 = next
				j++
			case "curves", "ecdhe":
				b.curves = next
				j++
			case "crt-list":
				return nil, fmt.Errorf("line %d: crt-list is not supported yet", i+1)
			}
		}
		if err := b.options(w[2:], i+1); err != nil {
			return nil, err
		}
		binds = append(binds, b)
	}
	var sites []nginx.Site
	for _, b := range binds {
		s, err := b.site(kind)
		if err != nil {
			return nil, err
		}
		sites = append(sites, s)
	}
	return sites, nil
}

func (b *bind) options(w []string, line int) error {
	for j, o := range w {
		next := ""
		if j+1 < len(w) {
			next = w[j+1]
		}
		switch o {
		case "ssl-min-ver", "ssl-max-ver":
			v, ok := names.Version(next)
			if !ok {
				return fmt.Errorf("line %d: unknown version %q", line, next)
			}
			if o == "ssl-min-ver" {
				b.min = v
			} else {
				b.max = v
			}
		case "no-tlsv13":
			b.max = min(b.max, names.TLS12)
		case "no-tlsv12":
			b.min = max(b.min, names.TLS13)
		case "prefer-client-ciphers":
			b.clientOrder = true
		}
	}
	return nil
}

func (b bind) site(kind nginx.CertKind) (nginx.Site, error) {
	s := nginx.Site{Name: b.name, Listen: []string{b.port}, Default: true, Line: b.line, CertPath: b.certs, Notes: b.notes}
	t := &s.Settings
	t.Family, t.ServerOrder = rules.HAProxy, !b.clientOrder
	for v := b.min; v <= b.max; v++ {
		t.Versions = append(t.Versions, v)
	}
	if len(t.Versions) == 0 {
		return s, fmt.Errorf("line %d: ssl-min-ver is above ssl-max-ver", b.line)
	}
	text := b.ciphers
	if text == "" {
		text = defaultCiphers
	}
	cl := names.Ciphers(text)
	t.Ciphers, t.SecLevel = cl.Suites, cl.SecLevel
	t.Ciphers13 = slices.Clone(rules.Default13)
	if b.suites13 != "" {
		t.Ciphers13 = nil
		for _, n := range strings.Split(b.suites13, ":") {
			if c, ok := names.SuiteCode(n); ok {
				t.Ciphers13 = append(t.Ciphers13, c)
			}
		}
	}
	if b.curves == "" {
		t.Groups, t.Tiers = nginx.Defaults()
	} else {
		for _, n := range strings.Split(b.curves, ":") {
			g, ok := names.Group(n)
			if !ok {
				return s, fmt.Errorf("line %d: unknown curve %q", b.line, n)
			}
			t.Groups = append(t.Groups, g)
		}
	}
	for _, c := range b.certs {
		k, err := kind(c)
		if err != nil {
			return s, fmt.Errorf("line %d: %w", b.line, err)
		}
		if !slices.Contains(t.Certs, k) {
			t.Certs = append(t.Certs, k)
		}
	}
	if len(t.Certs) == 0 {
		return s, fmt.Errorf("line %d: this bind has no crt", b.line)
	}
	if t.SecLevel > 0 && t.Versions[0] < names.TLS12 {
		s.Notes = append(s.Notes, nginx.Note{Line: b.line, Text: "TLS 1.0 and 1.1 are allowed here but will not work: OpenSSL 3 needs @SECLEVEL=0 in the ciphers for them."})
	}
	return s, nil
}

func plain(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(":+!@=_-.", r))
	})
}

// Render writes a config with only the encryption settings of the sites.
func Render(sites []nginx.Site, first int) (string, map[string]int) {
	port := map[string]int{}
	var b strings.Builder
	b.WriteString("global\n  maxconn 2000\n  ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets\n  tune.ssl.cachesize 0\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n")
	for i, s := range sites {
		p := first + i
		port[fmt.Sprint(i)] = p
		t := s.Settings
		var gs, cs, c13 []string
		for _, g := range t.Groups {
			gs = append(gs, names.GroupName(g))
		}
		for _, c := range t.Ciphers {
			cs = append(cs, names.SuiteName(c))
		}
		for _, c := range t.Ciphers13 {
			c13 = append(c13, names.SuiteName(c))
		}
		crts := ""
		for _, c := range t.Certs {
			crts += " crt /box/" + c + ".both.pem"
		}
		fmt.Fprintf(&b, "frontend f%d\n  bind :%d ssl%s ssl-min-ver %s ssl-max-ver %s", i, p, crts, tls(t.Versions[0]), tls(t.Versions[len(t.Versions)-1]))
		if len(cs) > 0 {
			fmt.Fprintf(&b, " ciphers %s:@SECLEVEL=%d", strings.Join(cs, ":"), t.SecLevel)
		}
		if len(c13) > 0 {
			fmt.Fprintf(&b, " ciphersuites %s", strings.Join(c13, ":"))
		}
		if len(t.Tiers) == 0 {
			fmt.Fprintf(&b, " curves %s", strings.Join(gs, ":"))
		}
		if !t.ServerOrder {
			b.WriteString(" prefer-client-ciphers")
		}
		b.WriteString("\n  http-request return status 200\n")
	}
	return b.String(), port
}

func tls(v uint16) string { return "TLSv" + strings.TrimPrefix(names.VersionName(v), "TLS ") }
