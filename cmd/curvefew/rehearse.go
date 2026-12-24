package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/cbom"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/proof"
	"github.com/AyushCoder9/curvefew/internal/recording"
	"github.com/AyushCoder9/curvefew/internal/rehearse"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/ring"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

type pairs map[string]string

func (p pairs) String() string { return "" }
func (p pairs) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return errors.New("use path=kind, for example /etc/ssl/site.pem=p384")
	}
	p[k] = v
	return nil
}

type common struct {
	server, image, clients string
	rulesOnly, everyone    bool
	certs                  pairs
}

func (c *common) add(f *flag.FlagSet) {
	c.certs = pairs{}
	f.StringVar(&c.server, "server", "", "nginx, haproxy, envoy, caddy, ssh or aws (default: guess from the file)")
	f.StringVar(&c.image, "image", "", "the server version you run, as a Docker image, such as nginx:1.30")
	f.StringVar(&c.clients, "clients", "", "your recording (default: the built-in programs)")
	f.BoolVar(&c.rulesOnly, "rules-only", false, "predict without starting the real server")
	f.BoolVar(&c.everyone, "everyone", false, "count clients that never finished a connection, such as scanners")
	f.Var(c.certs, "cert", "key type of a certificate, as path=kind (can be repeated)")
}

func (c *common) options(file, text string) (rehearse.Options, error) {
	dir := filepath.Dir(file)
	o := rehearse.Options{Family: c.server, Image: c.image, RulesOnly: c.rulesOnly, Certs: c.certs, Dir: dir, Before: rehearse.From(dir), After: rehearse.From(dir)}
	if o.Family == "" {
		o.Family = rehearse.Guess(file, text)
	}
	if !slices.Contains(rehearse.Families, o.Family) {
		return o, fmt.Errorf("Curvefew does not know the server %q", o.Family)
	}
	return o, fillClients(&o, c.clients, nil, c.everyone)
}

// fillClients loads the clients that speak the protocol of the config.
func fillClients(o *rehearse.Options, path string, partners map[string]string, everyone bool) error {
	if path == "" {
		o.Clients, o.SSH = report.Lab(), report.SSHLab()
		return nil
	}
	rec, err := recording.Open(path)
	if err != nil {
		return err
	}
	n, skipped := 0, 0
	if o.Family == rules.SSH {
		o.SSH, skipped = rec.ReportSSH(everyone)
		n = len(o.SSH)
	} else {
		o.Clients, skipped = rec.Report(partners, everyone)
		n = len(o.Clients)
	}
	if n == 0 {
		what := "TLS"
		if o.Family == rules.SSH {
			what = "SSH"
		}
		return fmt.Errorf("%s has no %s client that finished a connection. Add --everyone to include the other %d", path, what, skipped)
	}
	return nil
}

const maxConfig = 1 << 20

func readConfig(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if st.Size() > maxConfig {
		return "", fmt.Errorf("%s is too large to be a config", path)
	}
	b, err := os.ReadFile(path)
	return string(b), err
}

func cmdRehearse(ctx context.Context, args []string) error {
	f := flags("rehearse", "Compare two versions of a server config and see who the change would lock out or weaken.")
	var c common
	c.add(f)
	asJSON := f.Bool("json", false, "print the full result as JSON")
	asMarkdown := f.Bool("markdown", false, "print the pull request comment")
	sign := f.String("sign", "", "write a signed record to this file")
	send := f.Bool("send", false, "also put the result on your dashboard (see connect)")
	seenLive := f.String("seen-live", "", "results of a live window on this new config, from ring start --results")
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 2 {
		return errors.New("rehearse needs the old file and the new file")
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
	o.Before = rehearse.From(filepath.Dir(plain[0]))
	rs, err := rehearse.Run(ctx, before, after, o)
	if err != nil {
		return err
	}
	if *seenLive != "" {
		l, err := openLive(*seenLive, after)
		if err != nil {
			return err
		}
		report.SeenLive(rs, func(s *hello.Shape) bool { return l.Passed[ring.ShapeKey(s)] > 0 }, o.Clients)
	}
	switch {
	case *asJSON:
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		err = e.Encode(rs)
	case *asMarkdown:
		fmt.Print(report.Markdown(rs))
	default:
		show(rs, o)
	}
	if err == nil && *sign != "" {
		err = signRecord(*sign, plain[1], after, rs)
	}
	if err == nil && *send {
		err = sendRehearsal(ctx, plain[1], after, rs)
	}
	if err == nil && slices.ContainsFunc(rs, func(r report.Report) bool { return r.Blocked }) {
		return errFound
	}
	return err
}

type signedRecord struct {
	*proof.Envelope
	Public proof.Public `json:"publicKey"`
}

func makeRecord(name, settings string, rs []report.Report) (*signedRecord, error) {
	key, err := signingKey()
	if err != nil {
		return nil, err
	}
	env, err := key.Sign(filepath.Base(name), []byte(settings), proof.Predicate{When: time.Now().UTC().Truncate(time.Second), Tool: "curvefew " + version, Results: rs})
	return &signedRecord{env, key.Public()}, err
}

func signRecord(out, name, settings string, rs []report.Report) error {
	r, err := makeRecord(name, settings, rs)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Signed record written to %s with key %s\n", out, r.Public.ID())
	return nil
}

func cmdVerify(_ context.Context, args []string) error {
	f := flags("verify", "Check that a signed record has not been changed.")
	want := f.String("key", "", "the key ID you expect. Without it you only know the record matches the key inside it")
	settings := f.String("settings", "", "also check that the record is about this file")
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 1 {
		return errors.New("verify needs one record")
	}
	b, err := os.ReadFile(plain[0])
	if err != nil {
		return err
	}
	var rec struct {
		proof.Envelope
		Public proof.Public `json:"publicKey"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return fmt.Errorf("%s is not a record: %w", plain[0], err)
	}
	s, err := proof.Check(&rec.Envelope, rec.Public)
	if err != nil {
		return err
	}
	if *want != "" && rec.Public.ID() != *want {
		return fmt.Errorf("signed by key %s, not %s", rec.Public.ID(), *want)
	}
	if *settings != "" {
		b, err := os.ReadFile(*settings)
		if err != nil {
			return err
		}
		if s.Subject[0].Digest["sha256"] != proof.Digest(b) {
			return fmt.Errorf("the record is about a different version of %s", *settings)
		}
	}
	fmt.Printf("Both signatures hold. Signed by key %s, about %s.\n", rec.Public.ID(), report.Clean(s.Subject[0].Name))
	if *want == "" {
		fmt.Println("Compare the key with the one your team publishes, or pass it with --key.")
	}
	return nil
}

func cmdStrictest(_ context.Context, args []string) error {
	f := flags("strictest", "Search for the tightest settings that lock out, weaken and slow down nobody.")
	var c common
	c.add(f)
	lose := f.Int("lose", 0, "how many clients you could live without")
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 1 {
		return errors.New("strictest needs one config")
	}
	text, err := readConfig(plain[0])
	if err != nil {
		return err
	}
	o, err := c.options(plain[0], text)
	if err != nil {
		return err
	}
	if o.Family == rules.SSH {
		return strictestSSH(text, o, *lose)
	}
	sites, err := o.Parse(text)
	if err != nil {
		return err
	}
	shapes := shapesOf(o)
	for _, s := range sites {
		start := time.Now()
		got := verdict.Strictest(shapes, s.Settings, *lose)
		var vs, gs []string
		for _, v := range got.Settings.Versions {
			vs = append(vs, names.VersionName(v))
		}
		for _, g := range got.Settings.Groups {
			gs = append(gs, names.GroupName(g))
		}
		fmt.Printf("\n%s\n", bold(report.Clean(s.Name)))
		fmt.Printf("  Versions      %s\n  Key exchange  %s\n  Ciphers       %d instead of %d\n", strings.Join(vs, ", "), strings.Join(gs, ", "), len(got.Settings.Ciphers), len(s.Settings.Ciphers))
		fmt.Printf("  Locks out %d of %d clients. Tried %d combinations in %s.\n", got.Lost, len(shapes), got.Tried, time.Since(start).Round(time.Millisecond))
		if s.Settings.Family == rules.NGINX {
			fmt.Printf("\n  %s\n", strings.ReplaceAll(lines(got.Settings), "\n", "\n  "))
		}
	}
	return nil
}

func shapesOf(o rehearse.Options) (out []*hello.Shape) {
	for _, x := range o.Clients {
		out = append(out, x.Shape)
	}
	return out
}

func sshShapes(o rehearse.Options) (out []*ssh.Shape) {
	for _, x := range o.SSH {
		out = append(out, x.Shape)
	}
	return out
}

func strictestSSH(text string, o rehearse.Options, lose int) error {
	s, err := ssh.Read(text, o.Image, o.After)
	if err != nil {
		return err
	}
	shapes := sshShapes(o)
	got, lost := ssh.Strictest(shapes, *s, lose)
	fmt.Printf("\n%s\n  Locks out %d of %d clients.\n\n", bold("SSH on port "+s.Port), lost, len(shapes))
	for _, l := range []struct {
		name string
		list []string
	}{{"KexAlgorithms", got.Kex}, {"HostKeyAlgorithms", got.HostKeys}, {"Ciphers", got.Ciphers}, {"MACs", got.MACs}} {
		fmt.Printf("  %s %s\n", l.name, strings.Join(l.list, ","))
	}
	return nil
}

func cmdUnused(_ context.Context, args []string) error {
	f := flags("unused", "List the settings that none of your clients needs. Removing any one of them changes nothing for them.")
	var c common
	c.add(f)
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 1 {
		return errors.New("unused needs one config")
	}
	text, err := readConfig(plain[0])
	if err != nil {
		return err
	}
	o, err := c.options(plain[0], text)
	if err != nil {
		return err
	}
	say := func(site string, total int, list []verdict.Change) {
		fmt.Printf("\n%s\n%d of %d settings are needed by nobody.\n", bold(report.Clean(site)), len(list), total)
		for _, x := range list {
			v := x.Value
			if x.Kind == "certificate" {
				v = verdict.CertName(v)
			}
			fmt.Printf("  %-15s %s\n", strings.ToLower(kindName(x.Kind)), v)
		}
	}
	if o.Family == rules.SSH {
		s, err := ssh.Read(text, o.Image, o.After)
		if err != nil {
			return err
		}
		say("SSH on port "+s.Port, len(s.Kex)+len(s.HostKeys)+len(s.Ciphers)+len(s.MACs), ssh.Unused(sshShapes(o), *s))
	} else {
		sites, err := o.Parse(text)
		if err != nil {
			return err
		}
		for _, x := range sites {
			s := x.Settings
			say(x.Name, len(s.Versions)+len(s.Groups)+len(s.Ciphers)+len(s.Certs), verdict.Unused(shapesOf(o), s))
		}
	}
	fmt.Println("\nEach one is safe to remove by itself. If you remove several, rehearse the result. A client you have not recorded may still need one.")
	return nil
}

// lines writes settings the way nginx wants them.
func lines(s rules.Settings) string {
	var vs, gs, cs []string
	for _, v := range s.Versions {
		vs = append(vs, "TLSv"+strings.TrimPrefix(strings.TrimSuffix(names.VersionName(v), ".0"), "TLS "))
	}
	i := 0
	tiers := s.Tiers
	if len(tiers) == 0 {
		tiers = []int{len(s.Groups)}
	}
	for _, n := range tiers {
		var t []string
		for ; n > 0 && i < len(s.Groups); n, i = n-1, i+1 {
			t = append(t, names.GroupName(s.Groups[i]))
		}
		gs = append(gs, strings.Join(t, ":"))
	}
	for _, c := range s.Ciphers {
		cs = append(cs, names.SuiteName(c))
	}
	out := "ssl_protocols " + strings.Join(vs, " ") + ";\nssl_ecdh_curve " + strings.Join(gs, "/") + ";"
	if s.Versions[0] < names.TLS13 {
		out += "\nssl_ciphers " + strings.Join(cs, ":") + ";"
	}
	return out
}

func cmdInventory(_ context.Context, args []string) error {
	f := flags("inventory", "Write a CycloneDX 1.7 list of the encryption a server offers and what its clients receive.")
	var c common
	c.add(f)
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) != 1 {
		return errors.New("inventory needs one config")
	}
	text, err := readConfig(plain[0])
	if err != nil {
		return err
	}
	o, err := c.options(plain[0], text)
	if err != nil {
		return err
	}
	b, err := inventory(text, o)
	if err == nil {
		_, err = os.Stdout.Write(append(b, '\n'))
	}
	return err
}

func inventory(text string, o rehearse.Options) ([]byte, error) {
	if o.Family == rules.SSH {
		s, err := ssh.Read(text, o.Image, o.After)
		if err != nil {
			return nil, err
		}
		return cbom.WriteSSH(s, sshShapes(o), version)
	}
	sites, err := o.Parse(text)
	if err != nil {
		return nil, err
	}
	return cbom.Write(sites, o.Clients, version)
}

/* ---------- printing ---------- */

var colour = func() bool {
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
}()

func paint(code, s string) string {
	if !colour {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}
func bold(s string) string { return paint("1", s) }

func show(rs []report.Report, o rehearse.Options) {
	for _, r := range rs {
		fmt.Printf("\n%s  (%s, %d clients)\n%s\n", bold(report.Clean(r.Site)), r.Server, len(r.Rows), r.Headline)
		for _, n := range r.Notes {
			fmt.Printf("  %s %s\n", paint("33", fmt.Sprintf("line %d:", n.Line)), n.Text)
		}
		shown := 0
		surprises := 0
		for _, x := range r.Rows {
			if x.Surprise != "" {
				surprises++
			}
			mark := ""
			switch x.Kind {
			case verdict.LockedOut:
				mark = paint("31;1", "locked out")
			case verdict.Weaker:
				mark = paint("33;1", "weaker    ")
			case verdict.ExtraTrip:
				mark = paint("36", "extra trip")
			default:
				continue
			}
			if shown++; shown > 25 {
				continue
			}
			fmt.Printf("  %s  %-28s %s\n", mark, report.Clean(x.Name), x.Reason)
			if len(x.Fix) > 0 {
				var parts []string
				for _, c := range x.Fix {
					parts = append(parts, c.String())
				}
				fmt.Printf("              %-28s Smallest fix: %s\n", "", strings.Join(parts, " and "))
			}
		}
		if shown > 25 {
			fmt.Printf("  and %d more. Use --json to see them all.\n", shown-25)
		}
		live := 0
		for _, x := range r.Rows {
			if x.Evidence == report.Live {
				live++
			}
		}
		if live > 0 {
			fmt.Printf("  %s already got through a real live window with these settings.\n", plural(live, "client", "clients"))
		}
		if surprises > 0 {
			fmt.Printf("  The real server surprised the quick prediction %d times. Its answers are the ones shown.\n", surprises)
		}
	}
	if o.RulesOnly && o.Family != rules.AWS {
		fmt.Println("\nThese are predictions. Leave out --rules-only to ask the real server.")
	}
	fmt.Println()
}
