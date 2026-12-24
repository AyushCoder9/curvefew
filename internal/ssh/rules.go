package ssh

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

// Settings is everything about an SSH server that decides whether a client gets in.
type Settings struct {
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostKeys"` // signature methods it offers, after leaving out those it has no key for
	Ciphers  []string `json:"ciphers"`
	MACs     []string `json:"macs"`
	Port     string   `json:"port"`
	Notes    []nginx.Note

	lines []string // checked and ready to run in a box
	keys  []string // kinds of host key
	own   map[string]bool
}

var (
	modernKex    = strings.Fields("mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com")
	ordinaryKex  = strings.Fields("curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521")
	groupKex     = strings.Fields("diffie-hellman-group-exchange-sha256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group14-sha256")
	newCiphers   = strings.Fields("chacha20-poly1305@openssh.com aes128-gcm@openssh.com aes256-gcm@openssh.com aes128-ctr aes192-ctr aes256-ctr")
	oldCiphers   = strings.Fields("chacha20-poly1305@openssh.com aes128-ctr aes192-ctr aes256-ctr aes128-gcm@openssh.com aes256-gcm@openssh.com")
	defaultMACs  = strings.Fields("umac-64-etm@openssh.com umac-128-etm@openssh.com hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-sha1-etm@openssh.com umac-64@openssh.com umac-128@openssh.com hmac-sha2-256 hmac-sha2-512 hmac-sha1")
	defaultHosts = strings.Fields(`ssh-ed25519-cert-v01@openssh.com ecdsa-sha2-nistp256-cert-v01@openssh.com ecdsa-sha2-nistp384-cert-v01@openssh.com ecdsa-sha2-nistp521-cert-v01@openssh.com
		sk-ssh-ed25519-cert-v01@openssh.com sk-ecdsa-sha2-nistp256-cert-v01@openssh.com rsa-sha2-512-cert-v01@openssh.com rsa-sha2-256-cert-v01@openssh.com
		ssh-ed25519 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 sk-ssh-ed25519@openssh.com sk-ecdsa-sha2-nistp256@openssh.com rsa-sha2-512 rsa-sha2-256`)
	supported = map[string][]string{ // what today's OpenSSH still has inside, in the order of "ssh -Q"
		"kexalgorithms":     strings.Fields("diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group-exchange-sha1 diffie-hellman-group-exchange-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521 curve25519-sha256 curve25519-sha256@libssh.org sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com mlkem768x25519-sha256"),
		"ciphers":           strings.Fields("3des-cbc aes128-cbc aes192-cbc aes256-cbc aes128-ctr aes192-ctr aes256-ctr aes128-gcm@openssh.com aes256-gcm@openssh.com chacha20-poly1305@openssh.com"),
		"macs":              strings.Fields("hmac-sha1 hmac-sha1-96 hmac-sha2-256 hmac-sha2-512 hmac-md5 hmac-md5-96 umac-64@openssh.com umac-128@openssh.com hmac-sha1-etm@openssh.com hmac-sha1-96-etm@openssh.com hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-md5-etm@openssh.com hmac-md5-96-etm@openssh.com umac-64-etm@openssh.com umac-128-etm@openssh.com"),
		"hostkeyalgorithms": strings.Fields("ssh-ed25519 ssh-ed25519-cert-v01@openssh.com sk-ssh-ed25519@openssh.com sk-ssh-ed25519-cert-v01@openssh.com ecdsa-sha2-nistp256 ecdsa-sha2-nistp256-cert-v01@openssh.com ecdsa-sha2-nistp384 ecdsa-sha2-nistp384-cert-v01@openssh.com ecdsa-sha2-nistp521 ecdsa-sha2-nistp521-cert-v01@openssh.com sk-ecdsa-sha2-nistp256@openssh.com sk-ecdsa-sha2-nistp256-cert-v01@openssh.com ssh-rsa ssh-rsa-cert-v01@openssh.com rsa-sha2-256 rsa-sha2-256-cert-v01@openssh.com rsa-sha2-512 rsa-sha2-512-cert-v01@openssh.com"),
	}
)

var release = regexp.MustCompile(`(?:version-|openssh[-_: ]v?)(\d+)\.(\d+)`)

// defaults is what an OpenSSH version offers when its config says nothing.
func defaults(image string) map[string][]string {
	major, minor := 10, 3
	if m := release.FindStringSubmatch(strings.ToLower(image)); m != nil {
		_, _ = fmt.Sscan(m[1]+" "+m[2], &major, &minor)
	}
	d := map[string][]string{"ciphers": newCiphers, "macs": defaultMACs, "hostkeyalgorithms": defaultHosts, "kexalgorithms": slices.Concat(modernKex, ordinaryKex)}
	if major < 10 {
		d["ciphers"] = oldCiphers
		first := []string{modernKex[2]}
		if minor >= 9 {
			first = []string{modernKex[1], modernKex[2], modernKex[0]}
		}
		d["kexalgorithms"] = slices.Concat(first, ordinaryKex, groupKex)
	}
	return d
}

type directive struct {
	key, value string
	line       int
	from       string // the drop-in it came from
}

var value = regexp.MustCompile(`^[A-Za-z0-9@.,*?+^_-]*$`)

func read(text, from string, line int, include nginx.Include, depth int) (out []directive, notes []nginx.Note, err error) {
	if len(text) > nginx.MaxFile {
		return nil, nil, fmt.Errorf("the file is too large")
	}
	for i, l := range strings.Split(text, "\n") {
		if from == "" {
			line = i + 1
		}
		l, _, _ = strings.Cut(strings.TrimSpace(l), " #")
		if l == "" || l[0] == '#' {
			continue
		}
		at := strings.IndexAny(l, " \t=")
		if at < 0 {
			continue
		}
		key, rest := strings.ToLower(l[:at]), strings.Trim(l[at:], " \t=")
		if key == "match" { // the rest is about some users or addresses, and none of our settings may be there
			break
		}
		if key != "include" {
			out = append(out, directive{key, strings.Trim(rest, `"`), line, from})
			continue
		}
		for _, p := range strings.Fields(strings.ReplaceAll(rest, `"`, "")) {
			var files []nginx.File
			if include != nil {
				if files, err = include(p); err != nil {
					return nil, nil, fmt.Errorf("line %d: %w", line, err)
				}
			}
			if len(files) == 0 {
				notes = append(notes, nginx.Note{Line: line, Text: fmt.Sprintf("Nothing was found for Include %s. If the server has files there, put them next to this one, because the first setting wins.", p)})
			}
			if depth > 8 {
				return nil, nil, fmt.Errorf("line %d: too many files include each other", line)
			}
			for _, f := range files {
				more, n, err := read(f.Text, f.Name, line, include, depth+1)
				if err != nil {
					return nil, nil, fmt.Errorf("%s: %w", f.Name, err)
				}
				out, notes = append(out, more...), append(notes, n...)
			}
		}
	}
	return out, notes, nil
}

// Read understands an sshd_config the way OpenSSH does: the first value for a setting wins, even when it
// comes from an included file, and everything after Match is ignored here.
func Read(text, image string, include nginx.Include) (*Settings, error) {
	ds, notes, err := read(text, "", 0, include.Limited(), 0)
	if err != nil {
		return nil, err
	}
	s := &Settings{Port: "22", Notes: notes, own: map[string]bool{}}
	set, first := map[string][]string{}, map[string]directive{}
	for _, d := range ds {
		switch d.key {
		case "pubkeyacceptedkeytypes", "hostbasedacceptedkeytypes":
			continue
		case "port":
			if _, ok := first["port"]; !ok {
				s.Port = d.value
			}
		case "hostkey":
			k := keyKind(d.value)
			if k == "" {
				s.Notes = append(s.Notes, nginx.Note{Line: d.line, Text: "The type of this HostKey is not clear from its name, so it was left out: " + path.Base(d.value)})
			} else if !slices.Contains(s.keys, k) {
				s.keys = append(s.keys, k)
			}
			continue
		}
		known, ours := supported[d.key]
		if w, ok := first[d.key]; ok {
			if ours && w.from != "" && d.from == "" && w.value != d.value {
				s.Notes = append(s.Notes, nginx.Note{Line: d.line, Text: fmt.Sprintf("This %s is ignored. %s sets it first, and in sshd_config the first one wins.", d.key, w.from)})
			}
			continue
		}
		first[d.key] = d
		if !ours {
			continue
		}
		if len(d.value) > 4096 || !value.MatchString(d.value) {
			return nil, fmt.Errorf("line %d: %s has characters that do not belong in it", d.line, d.key)
		}
		list, err := combine(d.value, defaults(image)[d.key], known)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", d.line, err)
		}
		set[d.key], s.own[d.key] = list, true
		s.lines = append(s.lines, d.key+" "+d.value)
	}
	for k, v := range defaults(image) {
		if set[k] == nil {
			set[k] = v
		}
	}
	if len(s.keys) == 0 {
		s.keys = []string{"rsa", "ecdsa", "ed25519"}
	}
	s.Kex, s.Ciphers, s.MACs = set["kexalgorithms"], set["ciphers"], set["macs"]
	for _, a := range set["hostkeyalgorithms"] {
		if s.signs(a) {
			s.HostKeys = append(s.HostKeys, a)
		}
	}
	return s, nil
}

func (s *Settings) signs(alg string) bool {
	switch {
	case strings.Contains(alg, "cert-v01"), strings.HasPrefix(alg, "sk-"), strings.HasPrefix(alg, "webauthn"):
		return false // needs a host certificate, which we do not read
	case strings.Contains(alg, "rsa"):
		return slices.Contains(s.keys, "rsa")
	case strings.HasPrefix(alg, "ecdsa"):
		return slices.Contains(s.keys, "ecdsa") && alg == "ecdsa-sha2-nistp256"
	}
	return alg == "ssh-ed25519" && slices.Contains(s.keys, "ed25519")
}

func keyKind(file string) string {
	for _, k := range []string{"ed25519", "ecdsa", "rsa"} {
		if strings.Contains(strings.ToLower(path.Base(file)), k) {
			return k
		}
	}
	return ""
}

// combine applies the +, - and ^ forms: add, remove, and put first.
func combine(v string, base, known []string) ([]string, error) {
	mode := byte(0)
	if v != "" && strings.IndexByte("+-^", v[0]) >= 0 {
		mode, v = v[0], v[1:]
	}
	var list []string
	for _, p := range strings.Split(v, ",") {
		found := false
		for _, k := range known {
			if ok, _ := path.Match(p, k); ok {
				found = true
				if !slices.Contains(list, k) {
					list = append(list, k)
				}
			}
		}
		if !found && mode != '-' {
			return nil, fmt.Errorf("OpenSSH does not know %q", p)
		}
	}
	rest := slices.DeleteFunc(slices.Clone(base), func(b string) bool { return slices.Contains(list, b) })
	switch mode {
	case '+':
		return append(slices.Clone(base), slices.DeleteFunc(list, func(l string) bool { return slices.Contains(base, l) })...), nil
	case '-':
		if len(rest) == 0 {
			return nil, fmt.Errorf("this removes everything")
		}
		return rest, nil
	case '^':
		return append(list, rest...), nil
	}
	return list, nil
}

// Render writes a config with nothing but these settings, for the box. Host keys are throwaway ones.
func (s *Settings) Render(port int) string {
	b := fmt.Sprintf("Port %d\nPidFile none\nMaxStartups 200\nLogLevel ERROR\nPasswordAuthentication no\n", port)
	for _, k := range s.keys {
		b += "HostKey /tmp/keys/" + k + "\n"
	}
	return b + strings.Join(s.lines, "\n") + "\n"
}

/* ---------- predicting and judging ---------- */

func aead(cipher string) bool {
	return strings.Contains(cipher, "gcm") || strings.HasPrefix(cipher, "chacha20")
}

// PostQuantum says whether a key exchange protects against future quantum computers.
func PostQuantum(kex string) bool {
	return strings.HasPrefix(kex, "mlkem") || strings.HasPrefix(kex, "sntrup")
}

func first(client, server []string) string {
	for _, c := range client {
		if c != other && slices.Contains(server, c) {
			return c
		}
	}
	return ""
}

// Why a client was refused.
const (
	WhyKex     rules.Why = "ssh-key-exchange"
	WhyHostKey rules.Why = "ssh-host-key"
	WhyCipher  rules.Why = "ssh-cipher"
	WhyMAC     rules.Why = "ssh-mac"
)

// Predict says what the two would agree on (RFC 4253, section 7.1).
func Predict(c *Shape, s *Settings) rules.Outcome {
	var o rules.Outcome
	no := func(w rules.Why) rules.Outcome { return rules.Outcome{Why: w} }
	if o.Kex = first(c.Kex, s.Kex); o.Kex == "" {
		return no(WhyKex)
	}
	if o.HostKey = first(c.HostKeys, s.HostKeys); o.HostKey == "" {
		return no(WhyHostKey)
	}
	pick := func(ciphers, macs []string) (enc, mac string, why rules.Why) {
		if enc = first(ciphers, s.Ciphers); enc == "" {
			return "", "", WhyCipher
		}
		if !aead(enc) {
			if mac = first(macs, s.MACs); mac == "" {
				return "", "", WhyMAC
			}
		}
		return enc, mac, ""
	}
	if o.Enc, o.MAC, o.Why = pick(c.Ciphers, c.MACs); o.Why != "" {
		return no(o.Why)
	}
	if c.Back != nil {
		if _, _, why := pick(c.Back.Ciphers, c.Back.MACs); why != "" {
			return no(why)
		}
	}
	o.OK = true
	return o
}

func weakKex(k string) bool { return strings.HasSuffix(k, "-sha1") }
func weakCipher(c string) bool {
	return strings.HasSuffix(c, "-cbc") || strings.HasPrefix(c, "arcfour") || strings.HasPrefix(c, "3des") || strings.HasPrefix(c, "blowfish")
}
func weakMAC(m string) bool { return strings.Contains(m, "sha1") || strings.Contains(m, "md5") }
func weakKey(k string) bool { return k == "ssh-rsa" || k == "ssh-dss" }

// Judge compares what a client gets today with what it would get tomorrow.
func Judge(before, after rules.Outcome) verdict.Result {
	r := verdict.Result{Kind: verdict.Fine, Before: before, After: after}
	switch {
	case !before.OK && !after.OK:
		r.Kind = verdict.StillOut
	case !after.OK:
		r.Kind = verdict.LockedOut
	case before.OK:
		for _, l := range []struct {
			loss verdict.Loss
			lost bool
		}{
			{verdict.LossPQ, PostQuantum(before.Kex) && !PostQuantum(after.Kex)},
			{verdict.LossKex, !weakKex(before.Kex) && weakKex(after.Kex)},
			{verdict.LossCipher, !weakCipher(before.Enc) && weakCipher(after.Enc) || !weakMAC(before.MAC) && weakMAC(after.MAC)},
			{verdict.LossCert, !weakKey(before.HostKey) && weakKey(after.HostKey)},
		} {
			if l.lost {
				r.Losses = append(r.Losses, l.loss)
			}
		}
		if len(r.Losses) > 0 {
			r.Kind = verdict.Weaker
		}
	}
	return r
}

// Short drops the owner from a name, which matters to programs and not to people.
func Short(alg string) string { s, _, _ := strings.Cut(alg, "@"); return s }

// Reason explains a verdict in a sentence.
func Reason(v verdict.Result) string {
	b, a := v.Before, v.After
	switch v.Kind {
	case verdict.LockedOut:
		switch a.Why {
		case WhyKex:
			return "It has no key exchange method in common with the server."
		case WhyHostKey:
			return "It cannot check any of the server's host keys."
		case WhyCipher:
			return "It has no cipher in common with the server."
		case WhyMAC:
			return "It has no integrity check (MAC) in common with the server."
		}
		return "The server refused it without saying why."
	case verdict.Weaker:
		switch v.Losses[0] {
		case verdict.LossPQ:
			return fmt.Sprintf("Key exchange drops from %s to %s, which a future quantum computer could break.", Short(b.Kex), Short(a.Kex))
		case verdict.LossKex:
			return fmt.Sprintf("Key exchange drops from %s to %s, which relies on SHA-1.", Short(b.Kex), Short(a.Kex))
		case verdict.LossCipher:
			return fmt.Sprintf("Its cipher drops from %s to %s.", with(b), with(a))
		}
		return fmt.Sprintf("The host key check drops from %s to %s, which relies on SHA-1.", Short(b.HostKey), Short(a.HostKey))
	}
	return ""
}

func with(o rules.Outcome) string {
	if o.MAC == "" {
		return Short(o.Enc)
	}
	return Short(o.Enc) + " with " + Short(o.MAC)
}

// Advice is what the client's owner can do.
func Advice(o rules.Outcome) string {
	if o.Why == WhyHostKey {
		return "Update the SSH client to one that knows Ed25519 or RSA with SHA-2 host keys."
	}
	return "Update the SSH client, or turn on a newer method in its settings."
}

// Fix finds the fewest additions to the server that let the client in again. The order of the client's
// own list decides between them, except that weak methods come last.
func Fix(c *Shape, s Settings) []verdict.Change {
	var out []verdict.Change
	for range 4 {
		o := Predict(c, &s)
		if o.OK {
			return out
		}
		add := func(kind string, wants []string, has *[]string, weak func(string) bool, can func(string) bool) bool {
			best := ""
			for _, w := range wants {
				if can(w) && (best == "" || weak(best) && !weak(w)) {
					best = w
				}
			}
			if best == "" {
				return false
			}
			*has = append(slices.Clone(*has), best)
			out = append(out, verdict.Change{Kind: kind, Value: best})
			return true
		}
		in := func(key string) func(string) bool {
			return func(a string) bool { return slices.Contains(supported[key], a) }
		}
		ok := false
		switch o.Why {
		case WhyKex:
			ok = add("ssh-kex", c.Kex, &s.Kex, weakKex, in("kexalgorithms"))
		case WhyHostKey:
			ok = add("ssh-host-key", c.HostKeys, &s.HostKeys, weakKey, func(a string) bool {
				return in("hostkeyalgorithms")(a) && (&Settings{keys: []string{"rsa", "ecdsa", "ed25519"}}).signs(a)
			})
		case WhyCipher, WhyMAC:
			cs, ms := c.Ciphers, c.MACs
			if c.Back != nil && first(cs, s.Ciphers) != "" && (aead(first(cs, s.Ciphers)) || first(ms, s.MACs) != "") {
				cs, ms = c.Back.Ciphers, c.Back.MACs
			}
			if o.Why == WhyCipher {
				ok = add("ssh-cipher", cs, &s.Ciphers, weakCipher, in("ciphers"))
			} else {
				ok = add("ssh-mac", ms, &s.MACs, weakMAC, in("macs"))
			}
		}
		if !ok {
			return nil
		}
	}
	return nil
}

func (s *Settings) lists() []struct {
	kind string
	list *[]string
} {
	return []struct {
		kind string
		list *[]string
	}{{"ssh-kex", &s.Kex}, {"ssh-host-key", &s.HostKeys}, {"ssh-cipher", &s.Ciphers}, {"ssh-mac", &s.MACs}}
}

// Unused lists methods that no known client depends on. Removing any one of them changes nothing for them.
func Unused(cs []*Shape, s Settings) []verdict.Change {
	var out []verdict.Change
	for i, l := range s.lists() {
		for j, name := range *l.list {
			n := s
			to := n.lists()[i].list
			*to = slices.Delete(slices.Clone(*to), j, j+1)
			if !slices.ContainsFunc(cs, func(c *Shape) bool { return Predict(c, &n) != Predict(c, &s) }) {
				out = append(out, verdict.Change{Kind: l.kind, Value: name})
			}
		}
	}
	return out
}

// Strictest removes methods, weakest first, while at most allowed clients are locked out and nobody is
// weaker. A post-quantum key exchange always stays.
func Strictest(cs []*Shape, s Settings, allowed int) (strict Settings, lost int) {
	base := make([]rules.Outcome, len(cs))
	for i, c := range cs {
		base[i] = Predict(c, &s)
	}
	fits := func(n Settings) (int, bool) {
		lost := 0
		for i, c := range cs {
			switch Judge(base[i], Predict(c, &n)).Kind {
			case verdict.LockedOut:
				lost++
			case verdict.Weaker:
				return 0, false
			}
		}
		return lost, lost <= allowed
	}
	for i, l := range s.lists() {
		order := slices.Clone(*l.list)
		slices.Reverse(order)
		weak := []func(string) bool{weakKex, weakKey, weakCipher, weakMAC}[i]
		slices.SortStableFunc(order, func(a, b string) int {
			switch {
			case weak(a) && !weak(b):
				return -1
			case weak(b) && !weak(a):
				return 1
			}
			return 0
		})
		for _, name := range order {
			n := s
			to := n.lists()[i].list
			*to = slices.DeleteFunc(slices.Clone(*to), func(x string) bool { return x == name })
			if len(*to) == 0 || PostQuantum(name) && !slices.ContainsFunc(*to, PostQuantum) {
				continue
			}
			if k, ok := fits(n); ok {
				s, lost = n, k
			}
		}
	}
	return s, lost
}
