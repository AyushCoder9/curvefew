// Package nginx reads the TLS part of an nginx config file the way nginx itself applies it.
//
// One rule surprises people. nginx picks the site by name for certificates, protocols and ciphers, but
// it takes ssl_ecdh_curve from the default site on that port, and "nginx -t" does not warn about it.
package nginx

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

// Site is one server block that speaks TLS.
type Site struct {
	Name    string   `json:"name"`
	Listen  []string `json:"listen"`
	Default bool     `json:"default"`
	Line    int      `json:"line"`

	Settings rules.Settings `json:"settings"`
	Notes    []Note         `json:"notes"`
	CertPath []string       `json:"certPaths"`

	lines []string // the encryption directives, checked and ready to run in a box
}

// Note is something worth telling the person, tied to a line of their file.
type Note struct {
	Line int    `json:"line"`
	Text string `json:"text"`
}

// File is one file of a config that is split over several.
type File struct{ Name, Text string }

// Include finds the files a config names in an include line, which may hold a pattern. None is not an error.
type Include func(pattern string) ([]File, error)

const maxIncludes = 200

// Limited stops files that include each other over and over.
func (f Include) Limited() Include {
	if f == nil {
		return nil
	}
	n := 0
	return func(pattern string) ([]File, error) {
		if n++; n > maxIncludes {
			return nil, fmt.Errorf("too many files include each other")
		}
		return f(pattern)
	}
}

// CertKind tells what kind of key a certificate file holds.
type CertKind func(path string) (string, error)

// KindFromName guesses from the file name. The browser demo uses it, because it never sees real files.
func KindFromName(p string) (string, error) {
	n := strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(path.Base(p)))
	for _, k := range []struct{ word, kind string }{
		{"mldsa", rules.CertMLDSA65}, {"p384", rules.CertP384}, {"384", rules.CertP384}, {"p256", rules.CertP256}, {"256", rules.CertP256},
		{"rsa4096", rules.CertRSA4096}, {"rsa3072", rules.CertRSA3072}, {"rsa", rules.CertRSA2048}, {"ec", rules.CertP256},
	} {
		if strings.Contains(n, k.word) {
			return k.kind, nil
		}
	}
	return "", fmt.Errorf("cannot tell the key type of %s from its name", p)
}

type directive struct {
	name string
	args []string
	line int
	kids []directive
	open bool
}

// DefaultGroups is what OpenSSL 3.5 offers when a config sets no curve list, in its preference tiers.
var (
	DefaultGroups = []uint16{names.X25519MLKEM768, names.X25519, names.P256, names.X448, names.P384, names.P521}
	defaultTiers  = []int{1, 2, 3}
)

const defaultCiphers = "HIGH:!aNULL:!MD5"

// MaxFile is the largest config we read.
const MaxFile = 1 << 20

func lex(text string) ([]directive, error) {
	if len(text) > MaxFile {
		return nil, fmt.Errorf("the file is larger than %d KB", MaxFile>>10)
	}
	root := &directive{}
	stack := []*directive{root}
	line := 1
	var words []string
	start := 0
	i := 0
	flush := func(open bool) {
		d := directive{line: start, open: open}
		if len(words) > 0 {
			d.name, d.args = words[0], words[1:]
		}
		top := stack[len(stack)-1]
		top.kids = append(top.kids, d)
		words = nil
	}
	for i < len(text) {
		c := text[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == ';':
			if len(words) > 0 {
				flush(false)
			}
			i++
		case c == '{':
			flush(true)
			top := stack[len(stack)-1]
			stack = append(stack, &top.kids[len(top.kids)-1])
			if len(stack) > 32 {
				return nil, fmt.Errorf("line %d: too many nested blocks", line)
			}
			i++
		case c == '}':
			if len(words) > 0 {
				return nil, fmt.Errorf("line %d: %q is missing its semicolon", start, words[0])
			}
			if len(stack) == 1 {
				return nil, fmt.Errorf("line %d: there is a } without a matching {", line)
			}
			stack = stack[:len(stack)-1]
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			if len(words) == 0 {
				start = line
			}
			begin := line
			i++
			for i < len(text) && text[i] != c {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				if text[i] == '\n' {
					line++
				}
				b.WriteByte(text[i])
				i++
			}
			if i >= len(text) {
				return nil, fmt.Errorf("line %d: a quote is never closed", begin)
			}
			i++
			words = append(words, b.String())
		default:
			j := i
			for j < len(text) && !strings.ContainsRune(" \t\r\n;{}", rune(text[j])) {
				if text[j] == '$' && j+1 < len(text) && text[j+1] == '{' { // ${name}
					if k := strings.IndexByte(text[j:], '}'); k > 0 {
						j += k
					}
				}
				j++
			}
			if len(words) == 0 {
				start = line
			}
			words = append(words, text[i:j])
			i = j
		}
	}
	if len(stack) > 1 {
		return nil, fmt.Errorf("line %d: the block %q is never closed", stack[len(stack)-1].line, stack[len(stack)-1].name)
	}
	if len(words) > 0 {
		return nil, fmt.Errorf("line %d: %q is missing its semicolon", start, words[0])
	}
	return root.kids, nil
}

func find(ds []directive, name string) (directive, bool) {
	for _, d := range slices.Backward(ds) {
		if d.name == name {
			return d, true
		}
	}
	return directive{}, false
}

func all(ds []directive, name string) []directive {
	var out []directive
	for _, d := range ds {
		if d.name == name {
			out = append(out, d)
		}
	}
	return out
}

// Files that every nginx has and that hold nothing about encryption.
var harmless = map[string]bool{"mime.types": true, "fastcgi_params": true, "fastcgi.conf": true, "proxy_params": true, "uwsgi_params": true, "scgi_params": true}

// spread puts included files in place of the lines that name them. What could not be found stays.
func spread(ds []directive, include Include, depth int) ([]directive, error) {
	if depth > 16 {
		return nil, fmt.Errorf("too many files include each other")
	}
	var out []directive
	for _, d := range ds {
		var err error
		if d.kids, err = spread(d.kids, include, depth+1); err != nil {
			return nil, err
		}
		if d.name != "include" || len(d.args) != 1 || include == nil {
			out = append(out, d)
			continue
		}
		files, err := include(d.args[0])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", d.line, err)
		}
		if len(files) == 0 {
			out = append(out, d)
		}
		for _, f := range files {
			kids, err := lex(f.Text)
			if err == nil {
				kids, err = spread(kids, include, depth+1)
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
			out = append(out, relined(kids, d.line)...)
		}
	}
	return out, nil
}

// relined points at the include line, because that is the line the person can see.
func relined(ds []directive, line int) []directive {
	for i := range ds {
		ds[i].line = line
		relined(ds[i].kids, line)
	}
	return ds
}

// Parse returns every TLS site in the file with the settings that really apply to it.
func Parse(text string, kind CertKind) ([]Site, error) { return ParseWith(text, kind, nil) }

// ParseWith also reads the files that this one includes.
func ParseWith(text string, kind CertKind, include Include) ([]Site, error) {
	top, err := lex(text)
	if err == nil {
		top, err = spread(top, include.Limited(), 0)
	}
	if err != nil {
		return nil, err
	}
	type scope struct{ http, server []directive }
	var blocks []scope
	collect := func(ds []directive) {
		for _, d := range ds {
			if d.name == "server" && d.open {
				blocks = append(blocks, scope{ds, d.kids})
			}
		}
	}
	collect(top) // a file from sites-enabled has no http block around it
	for _, d := range top {
		if d.name == "http" && d.open {
			collect(d.kids)
		}
	}

	get := func(b scope, name string) (directive, bool) {
		if d, ok := find(b.server, name); ok {
			return d, true
		}
		return find(b.http, name)
	}

	var sites []Site
	var scopes []scope
	for _, b := range blocks {
		var site Site
		tls := false
		for _, l := range all(b.server, "listen") {
			if len(l.args) == 0 {
				continue
			}
			port := l.args[0]
			if i := strings.LastIndexByte(port, ':'); i >= 0 && !strings.HasSuffix(port, "]") {
				port = port[i+1:]
			}
			if slices.Contains(l.args[1:], "ssl") || slices.Contains(l.args[1:], "quic") {
				tls = true
				if !slices.Contains(site.Listen, port) {
					site.Listen = append(site.Listen, port)
				}
			}
			if slices.Contains(l.args[1:], "default_server") {
				site.Default = true
			}
			if site.Line == 0 {
				site.Line = l.line
			}
		}
		if !tls {
			continue
		}
		if n, ok := find(b.server, "server_name"); ok && len(n.args) > 0 {
			site.Name = n.args[0]
		} else {
			site.Name = "port " + strings.Join(site.Listen, ", ")
		}
		if err := fill(&site, func(name string) (directive, bool) { return get(b, name) }, func(name string) []directive {
			if own := all(b.server, name); len(own) > 0 {
				return own
			}
			return all(b.http, name)
		}, kind); err != nil {
			return nil, err
		}
		for _, d := range append(all(b.http, "include"), all(b.server, "include")...) {
			if len(d.args) == 1 && !harmless[path.Base(d.args[0])] {
				site.Notes = append(site.Notes, Note{d.line, "Nothing was found for include " + path.Base(d.args[0]) + ", so its settings are not part of this."})
			}
		}
		sites = append(sites, site)
		scopes = append(scopes, b)
	}

	// The first site on a port is the default when none is marked.
	for i := range sites {
		for _, port := range sites[i].Listen {
			def := -1
			for j := range sites {
				if slices.Contains(sites[j].Listen, port) && (def < 0 || sites[j].Default && !sites[def].Default) {
					def = j
				}
			}
			if len(sites[def].Settings.Usable()) == 0 {
				sites[i].Settings.Dead = true
				sites[i].Notes = append(sites[i].Notes, Note{sites[def].Line, fmt.Sprintf(
					"Nobody can connect to port %s. Its default site, %s, allows only TLS versions that OpenSSL 3 has switched off.", port, sites[def].Name)})
			}
			if def == i {
				continue
			}
			own, set := get(scopes[i], "ssl_ecdh_curve")
			if !slices.Equal(sites[i].Settings.Groups, sites[def].Settings.Groups) {
				line := sites[i].Line
				if set {
					line = own.line
				}
				sites[i].Notes = append(sites[i].Notes, Note{line, fmt.Sprintf(
					"nginx ignores this site's ssl_ecdh_curve. Port %s takes it from its default site, %s: %s.", port, sites[def].Name, groupList(sites[def].Settings.Groups))})
				sites[i].Settings.Groups, sites[i].Settings.Tiers = slices.Clone(sites[def].Settings.Groups), slices.Clone(sites[def].Settings.Tiers)
			}
			break
		}
	}
	return sites, nil
}

func groupList(gs []uint16) string {
	var out []string
	for _, g := range gs {
		out = append(out, names.GroupName(g))
	}
	return strings.Join(out, ", ")
}

func fill(site *Site, get func(string) (directive, bool), list func(string) []directive, kind CertKind) error {
	s := &site.Settings
	s.Family = rules.NGINX
	s.Ciphers13 = slices.Clone(rules.Default13)
	note := func(line int, f string, a ...any) { site.Notes = append(site.Notes, Note{line, fmt.Sprintf(f, a...)}) }

	s.Versions = []uint16{names.TLS12, names.TLS13}
	protoLine := site.Line
	if d, ok := get("ssl_protocols"); ok {
		s.Versions = nil
		protoLine = d.line
		for _, a := range d.args {
			v, ok := names.Version(a)
			switch {
			case ok && !slices.Contains(s.Versions, v):
				s.Versions = append(s.Versions, v)
			case !ok && !strings.HasPrefix(a, "SSLv"):
				return fmt.Errorf("line %d: nginx does not know the protocol %q", d.line, a)
			}
		}
		slices.Sort(s.Versions)
	}

	for _, name := range []string{"ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve", "ssl_prefer_server_ciphers"} {
		if d, ok := get(name); ok && len(d.args) > 0 {
			if err := site.keep(d); err != nil {
				return err
			}
		}
	}
	for _, d := range list("ssl_conf_command") {
		if len(d.args) != 2 || !safeCommands[strings.ToLower(d.args[0])] {
			note(d.line, "This ssl_conf_command was left out of the rehearsal.")
			continue
		}
		note(d.line, "ssl_conf_command %s is applied by the real server only. The quick prediction ignores it.", d.args[0])
		if err := site.keep(d); err != nil {
			return err
		}
	}

	ciphers := defaultCiphers
	if d, ok := get("ssl_ciphers"); ok && len(d.args) > 0 {
		ciphers = d.args[0]
	}
	cl := names.Ciphers(ciphers)
	s.Ciphers, s.SecLevel = cl.Suites, cl.SecLevel
	if d, ok := get("ssl_ciphers"); ok {
		for _, w := range cl.Ignored {
			note(d.line, "OpenSSL 3.5 skips the word %q in ssl_ciphers.", w)
		}
		if len(cl.Suites) == 0 && (len(s.Versions) == 0 || s.Versions[0] < names.TLS13) {
			return fmt.Errorf("line %d: no usable cipher in ssl_ciphers", d.line)
		}
	}
	if s.SecLevel > 0 && len(s.Versions) > 0 && s.Versions[0] < names.TLS12 {
		note(protoLine, "TLS 1.0 and 1.1 are listed but will not work: OpenSSL 3 needs @SECLEVEL=0 in ssl_ciphers for them.")
	}

	s.Groups, s.Tiers = slices.Clone(DefaultGroups), slices.Clone(defaultTiers)
	if d, ok := get("ssl_ecdh_curve"); ok && len(d.args) > 0 && d.args[0] != "auto" {
		s.SetGroups(nil)
		tiers := strings.Split(d.args[0], "/") // OpenSSL 3.5: a slash separates preference tiers
		for _, tier := range tiers {
			list := strings.Split(tier, ":")
			for _, n := range list {
				g, ok := names.Group(strings.Trim(n, "?* "))
				if !ok {
					return fmt.Errorf("line %d: unknown curve %q in ssl_ecdh_curve", d.line, n)
				}
				s.Groups = append(s.Groups, g)
			}
			if len(tiers) > 1 {
				s.Tiers = append(s.Tiers, len(list))
			}
		}
	}
	if d, ok := get("ssl_prefer_server_ciphers"); ok && len(d.args) > 0 {
		s.ServerOrder = d.args[0] == "on"
	}
	_, s.DH = get("ssl_dhparam")

	for _, d := range list("ssl_certificate") {
		if len(d.args) == 0 {
			continue
		}
		site.CertPath = append(site.CertPath, d.args[0])
		k, err := kind(d.args[0])
		if err != nil {
			return fmt.Errorf("line %d: %w", d.line, err)
		}
		// OpenSSL keeps one certificate per key type. The later one wins.
		s.Certs = slices.DeleteFunc(s.Certs, func(o string) bool { return family(o) == family(k) })
		s.Certs = append(s.Certs, k)
	}
	if len(s.Certs) == 0 {
		return fmt.Errorf("line %d: %s has no ssl_certificate", site.Line, site.Name)
	}
	return nil
}

var safeCommands = map[string]bool{"groups": true, "curves": true, "ciphersuites": true, "cipherstring": true, "minprotocol": true, "maxprotocol": true, "signaturealgorithms": true, "options": true}

// keep stores a directive for the box, after making sure its words are plain setting values.
func (s *Site) keep(d directive) error {
	text := d.name
	for _, a := range d.args {
		if len(a) > 4096 || strings.ContainsFunc(a, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(":+!@=_-.,?/ *", r))
		}) {
			return fmt.Errorf("line %d: %s has characters that do not belong in it", d.line, d.name)
		}
		text += ` "` + a + `"`
	}
	s.lines = append(s.lines, text+";")
	return nil
}

// Render writes a new config with nothing but the encryption settings of these sites. Certificates are
// throwaway ones of the same kind. Ports are numbered from first, in the order the file first uses them.
func Render(sites []Site, first int) (text string, port map[string]int) {
	port = map[string]int{}
	var b strings.Builder
	b.WriteString("worker_processes 2;\npid /tmp/nginx.pid;\nerror_log /dev/stderr crit;\nevents { worker_connections 1024; }\nhttp {\n  access_log off;\n  ssl_session_cache off;\n  ssl_session_tickets off;\n")
	for i, s := range sites {
		b.WriteString("  server {\n")
		for _, l := range s.Listen {
			if port[l] == 0 {
				port[l] = first + len(port)
			}
			fmt.Fprintf(&b, "    listen %d ssl%s;\n", port[l], map[bool]string{true: " default_server"}[s.Default])
		}
		fmt.Fprintf(&b, "    server_name %s;\n", BoxName(i))
		for _, l := range s.lines {
			fmt.Fprintf(&b, "    %s\n", l)
		}
		for _, c := range s.Settings.Certs {
			fmt.Fprintf(&b, "    ssl_certificate /box/%s.pem;\n    ssl_certificate_key /box/%s.key;\n", c, c)
		}
		b.WriteString("    return 200;\n  }\n")
	}
	b.WriteString("}\n")
	return b.String(), port
}

// BoxName is the host name of a site inside the box.
func BoxName(i int) string { return fmt.Sprintf("site%d.rehearsal.test", i) }

func family(cert string) string {
	switch cert {
	case rules.CertP256, rules.CertP384:
		return "ec"
	case rules.CertMLDSA65:
		return "mldsa"
	}
	return "rsa"
}

// Defaults is OpenSSL 3.5's own key exchange list and its tiers.
func Defaults() (groups []uint16, tiers []int) {
	return slices.Clone(DefaultGroups), slices.Clone(defaultTiers)
}
