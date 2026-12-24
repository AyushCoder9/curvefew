// Package caddy reads the TLS settings of a Caddyfile. Caddy uses Go's own TLS, so the rules for Go apply.
package caddy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

// What Caddy 2 uses when a site says nothing (modules/caddytls/values.go).
var (
	defaultCiphers = []uint16{0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8}
	defaultGroups  = []uint16{names.X25519MLKEM768, names.X25519, names.P256}
	groups         = map[string]uint16{"x25519mlkem768": names.X25519MLKEM768, "x25519": names.X25519, "secp256r1": names.P256, "secp384r1": names.P384, "secp521r1": names.P521}
	// Go decides the order by itself, whatever the file says.
	order    = []uint16{names.X25519MLKEM768, names.X25519, names.P256, names.P384, names.P521}
	versions = map[string]uint16{"tls1.2": names.TLS12, "tls1.3": names.TLS13}
	suites   = map[string]uint16{
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": 0xC02C, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": 0xC030,
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256": 0xC02B, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": 0xC02F,
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": 0xCCA9, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": 0xCCA8,
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA": 0xC009, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA": 0xC013,
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA": 0xC00A, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA": 0xC014,
	}
)

type row struct {
	words []string
	line  int
	kids  []row
	open  bool
}

func lex(text string) ([]row, error) {
	root := &row{}
	stack := []*row{root}
	for i, l := range strings.Split(text, "\n") {
		var words []string
		for rest := strings.TrimSpace(l); rest != "" && rest[0] != '#'; rest = strings.TrimSpace(rest) {
			if q := rest[0]; q == '"' || q == '`' {
				end := strings.IndexByte(rest[1:], q)
				if end < 0 {
					return nil, fmt.Errorf("line %d: a quote is never closed", i+1)
				}
				words, rest = append(words, rest[1:1+end]), rest[end+2:]
				continue
			}
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			words, rest = append(words, rest[:end]), rest[end:]
		}
		if len(words) == 0 {
			continue
		}
		top := stack[len(stack)-1]
		if words[0] == "}" {
			if len(stack) == 1 {
				return nil, fmt.Errorf("line %d: there is a } without a matching {", i+1)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		open := words[len(words)-1] == "{"
		if open {
			words = words[:len(words)-1]
		}
		top.kids = append(top.kids, row{words: words, line: i + 1, open: open})
		if open {
			if stack = append(stack, &top.kids[len(top.kids)-1]); len(stack) > 32 {
				return nil, fmt.Errorf("line %d: too many nested blocks", i+1)
			}
		}
	}
	if len(stack) > 1 {
		return nil, fmt.Errorf("line %d: this block is never closed", stack[len(stack)-1].line)
	}
	return root.kids, nil
}

// Parse returns one site per address that speaks TLS.
func Parse(text string, kind nginx.CertKind, include nginx.Include) ([]nginx.Site, error) {
	if len(text) > nginx.MaxFile {
		return nil, fmt.Errorf("the file is too large")
	}
	top, err := lex(text)
	if err != nil {
		return nil, err
	}
	include = include.Limited()
	snippets, imports := map[string][]row{}, 0
	var notes []nginx.Note
	var spread func(rows []row, depth int) ([]row, error)
	spread = func(rows []row, depth int) (out []row, err error) {
		for _, r := range rows {
			if len(r.words) < 2 || r.words[0] != "import" || depth > 8 {
				if r.kids, err = spread(r.kids, depth+1); err != nil {
					return nil, err
				}
				out = append(out, r)
				continue
			}
			if imports++; imports > 1000 {
				return nil, fmt.Errorf("line %d: too many imports", r.line)
			}
			more, ok := snippets[r.words[1]]
			if !ok && include != nil {
				files, err := include(r.words[1])
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", r.line, err)
				}
				for _, f := range files {
					part, err := lex(f.Text)
					if err != nil {
						return nil, fmt.Errorf("%s: %w", f.Name, err)
					}
					more, ok = append(more, part...), true
				}
			}
			if !ok {
				notes = append(notes, nginx.Note{Line: r.line, Text: "Nothing was found for import " + r.words[1] + ", so its settings are not part of this."})
			}
			if more, err = spread(more, depth+1); err != nil {
				return nil, err
			}
			out = append(out, more...)
		}
		return out, nil
	}
	for _, r := range top {
		if len(r.words) == 1 && strings.HasPrefix(r.words[0], "(") {
			snippets[strings.Trim(r.words[0], "()")] = r.kids
		}
	}
	if top, err = spread(top, 0); err != nil {
		return nil, err
	}
	auto := rules.CertP256 // what Caddy asks a certificate authority for
	var sites []nginx.Site
	for _, r := range top {
		if len(r.words) == 0 { // global options
			for _, k := range r.kids {
				if len(k.words) == 2 && k.words[0] == "key_type" {
					auto = k.words[1]
				}
			}
			continue
		}
		if strings.HasPrefix(r.words[0], "(") || strings.HasPrefix(r.words[0], "&") {
			continue
		}
		rows := r.kids
		if !r.open { // a file with one site needs no braces
			rows = top[1:]
		}
		for _, a := range r.words {
			host, port, plain := address(strings.TrimSuffix(a, ","))
			if plain {
				continue
			}
			s, err := site(rows, auto, kind)
			if err != nil {
				return nil, err
			}
			s.Name, s.Listen, s.Line = host, []string{port}, r.line
			s.Notes = append(s.Notes, notes...)
			sites = append(sites, s)
		}
		if !r.open {
			break
		}
	}
	return sites, nil
}

func address(a string) (host, port string, plain bool) {
	scheme, rest, ok := strings.Cut(a, "://")
	if !ok {
		scheme, rest = "", a
	}
	rest, _, _ = strings.Cut(rest, "/")
	host, port = rest, "443"
	if i := strings.LastIndexByte(rest, ':'); i >= 0 && !strings.HasSuffix(rest, "]") {
		host, port = rest[:i], rest[i+1:]
	}
	if host == "" {
		host = "port " + port
	}
	return host, port, scheme == "http" || port == "80" || scheme == "" && host == "port "+port
}

func site(rows []row, auto string, kind nginx.CertKind) (nginx.Site, error) {
	s := nginx.Site{Default: true}
	t := &s.Settings
	*t = rules.Settings{Family: rules.Caddy, SecLevel: 2, Versions: []uint16{names.TLS12, names.TLS13}, Ciphers: slices.Clone(defaultCiphers), Ciphers13: slices.Clone(rules.Default13)}
	chosen := defaultGroups
	cert := auto
	for _, r := range rows {
		if len(r.words) == 0 || r.words[0] != "tls" {
			continue
		}
		if len(r.words) == 3 {
			k, err := kind(r.words[1])
			if err != nil {
				return s, fmt.Errorf("line %d: %w", r.line, err)
			}
			cert, s.CertPath = k, []string{r.words[1]}
		}
		for _, k := range r.kids {
			if len(k.words) == 0 {
				continue
			}
			bad := func(what, v string) error {
				return fmt.Errorf("line %d: Caddy does not know the %s %q", k.line, what, v)
			}
			switch k.words[0] {
			case "protocols":
				low, high := names.TLS12, names.TLS13
				for i, v := range k.words[1:] {
					n, ok := versions[v]
					if !ok {
						return s, bad("version", v)
					}
					if i == 0 {
						low = n
					} else {
						high = n
					}
				}
				if t.Versions = nil; low > high {
					return s, fmt.Errorf("line %d: the lowest version is above the highest", k.line)
				}
				for v := low; v <= high; v++ {
					t.Versions = append(t.Versions, v)
				}
			case "ciphers":
				t.Ciphers = nil
				for _, v := range k.words[1:] {
					n, ok := suites[v]
					switch {
					case ok:
						t.Ciphers = append(t.Ciphers, n)
					case !strings.HasPrefix(v, "TLS_AES_") && !strings.HasPrefix(v, "TLS_CHACHA20_"):
						return s, bad("cipher", v)
					}
				}
			case "curves":
				chosen = nil
				for _, v := range k.words[1:] {
					n, ok := groups[v]
					if !ok {
						return s, bad("curve", v)
					}
					chosen = append(chosen, n)
				}
			case "key_type":
				if len(k.words) == 2 && s.CertPath == nil {
					cert = k.words[1]
				}
			case "client_auth":
				s.Notes = append(s.Notes, nginx.Note{Line: k.line, Text: "Client certificates are not part of a rehearsal."})
			}
		}
	}
	for _, g := range order {
		if slices.Contains(chosen, g) {
			t.Groups = append(t.Groups, g)
		}
	}
	if !slices.Contains(rules.CertKinds, cert) {
		return s, fmt.Errorf("certificates of type %q are not supported yet", cert)
	}
	t.Certs = []string{cert}
	return s, nil
}

// Render writes a Caddyfile with only the encryption settings of the sites.
func Render(sites []nginx.Site, first int, host string) string {
	var b strings.Builder
	b.WriteString("{\n\tadmin off\n\tauto_https off\n\tpersist_config off\n}\n")
	write := func(name string, list []uint16, from map[string]uint16) {
		if len(list) == 0 {
			return
		}
		b.WriteString("\t\t" + name)
		for _, v := range list {
			for n, x := range from {
				if x == v {
					b.WriteString(" " + n)
				}
			}
		}
		b.WriteString("\n")
	}
	for i, s := range sites {
		t := s.Settings
		fmt.Fprintf(&b, "https://%s:%d {\n\ttls /box/%s.pem /box/%s.key {\n", host, first+i, t.Certs[0], t.Certs[0])
		write("protocols", []uint16{t.Versions[0], t.Versions[len(t.Versions)-1]}, versions)
		write("ciphers", t.Ciphers, suites)
		write("curves", t.Groups, groups)
		b.WriteString("\t}\n\trespond 200\n}\n")
	}
	return b.String()
}
