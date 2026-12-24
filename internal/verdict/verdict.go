// Package verdict compares what a client gets today with what it would get tomorrow.
package verdict

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

// Kind is the plain answer for one client.
type Kind string

const (
	Fine      Kind = "fine"
	ExtraTrip Kind = "extra-trip" // connects after a second try, which some devices handle badly
	Weaker    Kind = "weaker"     // connects, but with less protection than before
	LockedOut Kind = "locked-out"
	StillOut  Kind = "still-out" // could not connect before either
	Unknown   Kind = "unknown"
)

// Loss is one kind of protection that dropped.
type Loss string

const (
	LossPQ      Loss = "post-quantum"
	LossForward Loss = "forward-secrecy"
	LossVersion Loss = "version"
	LossCipher  Loss = "cipher"
	LossCert    Loss = "certificate"
	LossKex     Loss = "key-exchange" // SSH only
)

// Result is the verdict for one client.
type Result struct {
	Kind   Kind          `json:"kind"`
	Losses []Loss        `json:"losses,omitempty"`
	Before rules.Outcome `json:"before"`
	After  rules.Outcome `json:"after"`
}

func forward(o rules.Outcome) bool {
	if o.Version == names.TLS13 {
		return true
	}
	s, _ := names.SuiteOf(o.Cipher)
	return s.Kx == "ECDHE" || s.Kx == "DHE"
}

func aead(o rules.Outcome) bool { s, _ := names.SuiteOf(o.Cipher); return s.AEAD() }

// Bits of ordinary security behind each certificate key. A post-quantum one outranks them all.
var certRank = map[string]int{rules.CertRSA2048: 112, rules.CertRSA3072: 128, rules.CertP256: 128, rules.CertRSA4096: 140, rules.CertP384: 192, rules.CertMLDSA65: 1000}

// Judge compares two outcomes for the same client.
func Judge(before, after rules.Outcome) Result {
	r := Result{Kind: Fine, Before: before, After: after}
	switch {
	case !before.OK && !after.OK:
		r.Kind = StillOut
		return r
	case !after.OK:
		r.Kind = LockedOut
		return r
	case !before.OK:
		return r
	}
	if names.PostQuantum(before.Group) && !names.PostQuantum(after.Group) {
		r.Losses = append(r.Losses, LossPQ)
	}
	if forward(before) && !forward(after) {
		r.Losses = append(r.Losses, LossForward)
	}
	if after.Version < before.Version {
		r.Losses = append(r.Losses, LossVersion)
	}
	if aead(before) && !aead(after) {
		r.Losses = append(r.Losses, LossCipher)
	}
	if before.Cert != "" && after.Cert != "" && certRank[after.Cert] < certRank[before.Cert] {
		r.Losses = append(r.Losses, LossCert)
	}
	switch {
	case len(r.Losses) > 0:
		r.Kind = Weaker
	case after.Retry && !before.Retry:
		r.Kind = ExtraTrip
	}
	return r
}

// Change is one line to add to the server's settings.
type Change struct {
	Kind  string `json:"kind"` // version, group, certificate, cipher, security-level
	Value string `json:"value"`
}

func (c Change) String() string {
	switch c.Kind {
	case "version":
		return "allow " + c.Value
	case "group":
		return "add the key exchange " + c.Value
	case "certificate":
		return "also serve a " + CertName(c.Value) + " certificate"
	case "cipher":
		return "add the cipher " + c.Value
	case "ssh-kex":
		return "add " + c.Value + " to KexAlgorithms"
	case "ssh-host-key":
		return "offer a host key for " + c.Value
	case "ssh-cipher":
		return "add " + c.Value + " to Ciphers"
	case "ssh-mac":
		return "add " + c.Value + " to MACs"
	}
	return "add @SECLEVEL=0 to ssl_ciphers"
}

// CertName is how people say it.
func CertName(kind string) string {
	switch kind {
	case rules.CertP256:
		return "P-256"
	case rules.CertP384:
		return "P-384"
	case rules.CertRSA2048:
		return "RSA 2048"
	case rules.CertRSA3072:
		return "RSA 3072"
	case rules.CertRSA4096:
		return "RSA 4096"
	case rules.CertMLDSA65:
		return "ML-DSA-65"
	}
	return kind
}

// Fix finds the fewest additions that let the client in again. Each step repairs the reason the server
// gave last, and every candidate is run through the rules, because adding a version can also hurt.
func Fix(c *hello.Shape, s rules.Settings) []Change {
	for depth := 1; depth <= 4; depth++ {
		if f := repair(c, s, depth); f != nil {
			return f
		}
	}
	return nil
}

func repair(c *hello.Shape, s rules.Settings, depth int) []Change {
	o := rules.Predict(c, &s)
	if depth == 0 || o.OK {
		return nil
	}
	var options []option
	add := func(kind, value string, edit func(*rules.Settings)) {
		n := s.Clone()
		edit(&n)
		options = append(options, option{Change{kind, value}, n})
	}
	switch o.Why {
	case rules.WhyVersion:
		for _, v := range c.Versions() {
			if v >= names.TLS10 && !slices.Contains(s.Versions, v) {
				add("version", names.VersionName(v), func(n *rules.Settings) { n.Versions = append(n.Versions, v); slices.Sort(n.Versions) })
				break
			}
		}
		if len(options) == 0 && s.SecLevel > 0 {
			add("security-level", "0", func(n *rules.Settings) { n.SecLevel = 0 })
		}
	case rules.WhyGroup:
		groups, _ := c.Groups()
		for _, g := range []uint16{names.X25519MLKEM768, names.X25519, names.P384, names.P256, names.P521} {
			if slices.Contains(groups, g) && !slices.Contains(s.Groups, g) {
				add("group", names.GroupName(g), func(n *rules.Settings) { n.SetGroups(append(n.Groups, g)) })
			}
		}
	case rules.WhyCertificate, rules.WhyCurve:
		options = append(options, certOptions(s)...)
	case rules.WhyCipher:
		for _, code := range c.Ciphers {
			su, ok := names.SuiteOf(code)
			if !ok || slices.Contains(s.Ciphers, code) || su.Since == "TLSv1.3" || su.Auth == "None" || su.Enc == "None" || su.Kx != "ECDHE" && su.Kx != "RSA" {
				continue
			}
			add("cipher", su.Name, func(n *rules.Settings) { n.Ciphers = append(n.Ciphers, code) })
		}
		options = append(options, certOptions(s)...)
	}
	for _, op := range options {
		if rules.Predict(c, &op.next).OK {
			return []Change{op.change}
		}
	}
	if depth == 1 {
		return nil
	}
	for _, op := range options {
		if rest := repair(c, op.next, depth-1); rest != nil {
			return append([]Change{op.change}, rest...)
		}
	}
	return nil
}

type option struct {
	change Change
	next   rules.Settings
}

func certOptions(s rules.Settings) (out []option) {
	for _, k := range []string{rules.CertRSA3072, rules.CertP384, rules.CertP256, rules.CertRSA2048} {
		if slices.Contains(s.Certs, k) {
			continue
		}
		n := s.Clone()
		n.Certs = append(n.Certs, k)
		out = append(out, option{Change{"certificate", k}, n})
	}
	return out
}

// Advice is what the client's owner can do.
func Advice(o rules.Outcome) string {
	switch o.Why {
	case rules.WhyVersion:
		return "Update the TLS library, or turn on a newer TLS version in the client."
	case rules.WhyGroup:
		return "Update the TLS library, or add one of the server's key exchange methods to the client's list."
	case rules.WhyCertificate:
		return "Update the TLS library to one that can check this kind of certificate."
	case rules.WhyCurve:
		return "Turn on TLS 1.3, or add the certificate's curve to the client's curve list."
	case rules.WhyCipher:
		return "Update the TLS library, or turn on a modern cipher such as ECDHE with AES-GCM."
	}
	return "Update the TLS library."
}

// Reason explains a refusal in a sentence.
func Reason(o rules.Outcome) string {
	switch o.Why {
	case rules.WhyVersion:
		return "It does not speak any TLS version the server allows."
	case rules.WhyGroup:
		return "It has no key exchange method in common with the server."
	case rules.WhyCertificate:
		return "It cannot check the signature of this kind of certificate."
	case rules.WhyCurve:
		return "It uses " + names.VersionName(o.Version) + " and does not list the certificate's curve."
	case rules.WhyCipher:
		return "It has no cipher in common with the server."
	case rules.WhyMissing:
		return "Its message leaves out a part that TLS 1.3 requires."
	}
	return "The server refused it without saying why."
}

// Unused lists settings no recorded client depends on. Removing any one of them changes nothing for them.
func Unused(shapes []*hello.Shape, s rules.Settings) []Change {
	base := make([]rules.Outcome, len(shapes))
	for i, c := range shapes {
		base[i] = rules.Predict(c, &s)
	}
	same := func(n rules.Settings) bool {
		for i, c := range shapes {
			if rules.Predict(c, &n) != base[i] {
				return false
			}
		}
		return true
	}
	var out []Change
	for i, v := range s.Versions {
		n := s.Clone()
		n.Versions = slices.Delete(n.Versions, i, i+1)
		if len(n.Versions) > 0 && same(n) {
			out = append(out, Change{"version", names.VersionName(v)})
		}
	}
	for i, g := range s.Groups {
		n := s.Clone()
		n.SetGroups(slices.Delete(n.Groups, i, i+1))
		if len(n.Groups) > 0 && same(n) {
			out = append(out, Change{"group", names.GroupName(g)})
		}
	}
	for i, c := range s.Ciphers {
		n := s.Clone()
		n.Ciphers = slices.Delete(n.Ciphers, i, i+1)
		if same(n) {
			out = append(out, Change{"cipher", names.SuiteName(c)})
		}
	}
	for i, c := range s.Certs {
		n := s.Clone()
		n.Certs = slices.Delete(n.Certs, i, i+1)
		if len(n.Certs) > 0 && same(n) {
			out = append(out, Change{"certificate", c})
		}
	}
	return out
}

// Strict is the tightest set of settings found, and how much work it took to be sure.
type Strict struct {
	Settings rules.Settings `json:"settings"`
	Tried    int            `json:"tried"`
	Lost     int            `json:"lost"` // clients it locks out
}

// Strictest searches combinations of version floor, cipher families and key exchange methods. It returns
// the tightest one that locks out at most allowed clients and neither weakens nor slows anyone else.
func Strictest(shapes []*hello.Shape, s rules.Settings, allowed int) Strict {
	base := make([]rules.Outcome, len(shapes))
	for i, c := range shapes {
		base[i] = rules.Predict(c, &s)
	}
	families := []func(names.Suite) bool{
		func(x names.Suite) bool { return x.AEAD() && x.Kx == "ECDHE" },
		func(x names.Suite) bool { return x.Kx == "ECDHE" },
		func(x names.Suite) bool { return x.Kx == "ECDHE" || x.Kx == "RSA" && x.AEAD() },
		func(names.Suite) bool { return true },
	}
	order := slices.Clone(s.Groups)
	slices.SortStableFunc(order, func(a, b uint16) int { // post-quantum first
		if x, y := names.PostQuantum(a), names.PostQuantum(b); x != y {
			if x {
				return -1
			}
			return 1
		}
		return 0
	})
	best := Strict{Settings: s.Clone(), Lost: 0}
	bestScore := -1
	for floor := len(s.Versions) - 1; floor >= 0; floor-- {
		for fi, keep := range families {
			cs := slices.DeleteFunc(slices.Clone(s.Ciphers), func(c uint16) bool { x, ok := names.SuiteOf(c); return !ok || !keep(x) })
			for mask := 2; mask < 2<<min(len(order), 10); mask++ {
				n := s.Clone()
				n.Versions = n.Versions[floor:]
				n.Ciphers = cs
				n.SetGroups(n.Groups[:0])
				old := 0
				for i, g := range order {
					if mask>>(i+1)&1 == 1 {
						n.Groups = append(n.Groups, g)
						if !names.PostQuantum(g) {
							old++
						}
						if g == names.P256 {
							old++ // the curve being retired counts double
						}
					}
				}
				if !slices.ContainsFunc(n.Groups, names.PostQuantum) && slices.ContainsFunc(order, names.PostQuantum) {
					continue // never drop post-quantum to look strict
				}
				if pq := slices.IndexFunc(n.Groups, func(g uint16) bool { return !names.PostQuantum(g) }); mask&1 == 1 {
					if pq <= 0 {
						continue // nothing to put in a second tier
					}
					n.Tiers = []int{pq, len(n.Groups) - pq}
				}
				best.Tried++
				lost, ok := 0, true
				for i, c := range shapes {
					switch Judge(base[i], rules.Predict(c, &n)).Kind {
					case LockedOut:
						if lost++; lost > allowed {
							ok = false
						}
					case Weaker, ExtraTrip:
						ok = false
					}
					if !ok {
						break
					}
				}
				score := floor*10000 + (len(families)-fi)*1000 - old*10 - len(n.Groups)
				if ok && score > bestScore {
					bestScore, best.Settings, best.Lost = score, n, lost
				}
			}
		}
	}
	best.Settings.Ciphers = trim(shapes, base, best.Settings, best.Lost)
	return best
}

// trim drops ciphers one by one, last first, as long as nobody is worse off. TLS 1.3 ciphers stay.
func trim(shapes []*hello.Shape, base []rules.Outcome, s rules.Settings, allowed int) []uint16 {
	for i := len(s.Ciphers) - 1; i >= 0 && len(s.Ciphers) > 1; i-- {
		if s.Ciphers[i]>>8 == 0x13 {
			continue
		}
		n := s.Clone()
		n.Ciphers = slices.Delete(n.Ciphers, i, i+1)
		lost, ok := 0, true
		for j, c := range shapes {
			switch Judge(base[j], rules.Predict(c, &n)).Kind {
			case LockedOut:
				lost++
			case Weaker, ExtraTrip:
				ok = false
			}
		}
		if ok && lost <= allowed {
			s = n
		}
	}
	return s.Ciphers
}

// Headline sums up a whole rehearsal in one sentence.
func Headline(rs []Result) string {
	n := map[Kind]int{}
	for _, r := range rs {
		n[r.Kind]++
	}
	out, weak := n[LockedOut], n[Weaker]
	switch {
	case out == 0 && weak == 0 && n[ExtraTrip] == 0:
		return "Nobody is locked out, and nobody loses protection."
	case out == 0 && weak == 0:
		return fmt.Sprintf("Nobody is locked out. %s %s a second try to connect.", people(n[ExtraTrip]), plural(n[ExtraTrip], "needs", "need"))
	case out == 0:
		return fmt.Sprintf("Nobody is locked out, but %s would quietly lose %s.", people(weak), lossWord(rs))
	case weak == 0:
		return fmt.Sprintf("%s would be locked out.", upper(people(out)))
	}
	return fmt.Sprintf("%s would be locked out, and %d more would lose protection.", upper(people(out)), weak)
}

func lossWord(rs []Result) string {
	for _, r := range rs {
		if r.Kind == Weaker && !slices.Contains(r.Losses, LossPQ) {
			return "protection"
		}
	}
	return "post-quantum protection"
}

func people(n int) string { return fmt.Sprintf("%d %s", n, plural(n, "program", "programs")) }
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
func upper(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
