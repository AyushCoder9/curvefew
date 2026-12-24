package main

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/project"
	"github.com/AyushCoder9/curvefew/internal/proof"
	"github.com/AyushCoder9/curvefew/internal/rehearse"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

//go:embed audit.html
var auditPage string

// auditItem is one line of the inventory.
type auditItem struct {
	Kind, Name string
	Used       int    // clients that receive it
	Note       string // why it needs attention
}

type auditSite struct {
	Name, File, Server, Purpose string
	Clients, Connect            int
	Items                       []auditItem
	Unused                      []string
}

type auditRecord struct {
	File, About, Key, When, Result string
	Blocked                        bool
}

type auditDoc struct {
	Made, By, Version, Key string
	Sites                  []auditSite
	Records                []auditRecord
	Exceptions             []project.Exception
	Flagged                int
}

// concern says why something in use needs a plan. Dates are from NIST IR 8547 (initial public draft).
func concern(kind, name string) string {
	const quantum = "Not safe against future quantum computers. NIST's draft plan disallows this kind of key after 2035"
	switch kind {
	case "version":
		if name == "TLS 1.0" || name == "TLS 1.1" {
			return "Retired by RFC 8996. Does not count as strong cryptography"
		}
	case "group":
		if g, ok := names.Group(name); ok && !names.PostQuantum(g) {
			return quantum
		}
	case "certificate":
		switch name {
		case verdict.CertName(rules.CertMLDSA65):
		case verdict.CertName(rules.CertRSA2048):
			return quantum + ", and deprecates RSA 2048 after 2030"
		default:
			return quantum
		}
	case "cipher":
		c, _ := names.SuiteCode(name)
		s, _ := names.SuiteOf(c)
		switch {
		case strings.Contains(s.Enc, "3DES"), strings.Contains(s.Enc, "RC4"):
			return "Broken or close to it. Does not count as strong cryptography"
		case s.Kx == "RSA":
			return "No forward secrecy, so one stolen key opens old recordings"
		case !s.AEAD():
			return "Uses CBC, which has a history of attacks. TLS 1.3 removed it"
		}
	case "ssh-kex":
		switch {
		case strings.HasSuffix(name, "-sha1"):
			return "Relies on SHA-1"
		case !ssh.PostQuantum(name):
			return quantum
		}
	case "ssh-host-key":
		if name == "ssh-rsa" {
			return "Relies on SHA-1"
		}
		return quantum
	case "ssh-cipher":
		if strings.HasSuffix(name, "-cbc") {
			return "Uses CBC, which has known attacks in SSH"
		}
	case "ssh-mac":
		if strings.Contains(name, "sha1") || strings.Contains(name, "md5") {
			return "Relies on SHA-1 or MD5"
		}
	}
	return ""
}

func auditSites(file, text, purpose string, o rehearse.Options) ([]auditSite, error) {
	site := func(name string, clients, connect int) auditSite {
		return auditSite{Name: report.Clean(name), File: filepath.Base(file), Server: map[bool]string{true: o.Image, false: o.Family}[o.Image != ""], Purpose: purpose, Clients: clients, Connect: connect}
	}
	unused := func(list []verdict.Change) (out []string) {
		for _, c := range list {
			v := c.Value
			if c.Kind == "certificate" {
				v = verdict.CertName(v)
			}
			out = append(out, v)
		}
		return out
	}
	if o.Family == rules.SSH {
		s, err := ssh.Read(text, o.Image, o.After)
		if err != nil {
			return nil, err
		}
		in, got := 0, map[string]int{}
		for _, c := range o.SSH {
			if x := ssh.Predict(c.Shape, s); x.OK {
				in++
				for _, a := range []string{x.Kex, x.HostKey, x.Enc, x.MAC} {
					got[a]++
				}
			}
		}
		out := site("SSH on port "+s.Port, len(o.SSH), in)
		for _, l := range []struct {
			kind string
			list []string
		}{{"ssh-kex", s.Kex}, {"ssh-host-key", s.HostKeys}, {"ssh-cipher", s.Ciphers}, {"ssh-mac", s.MACs}} {
			for _, a := range l.list {
				out.Items = append(out.Items, auditItem{l.kind, a, got[a], concern(l.kind, a)})
			}
		}
		out.Unused = unused(ssh.Unused(sshShapes(o), *s))
		return []auditSite{out}, nil
	}
	sites, err := o.Parse(text)
	if err != nil {
		return nil, err
	}
	var all []auditSite
	for _, x := range sites {
		s := x.Settings
		in, got := 0, map[string]int{}
		for _, c := range o.Clients {
			if a := rules.Predict(c.Shape, &s); a.OK {
				in++
				got["version"+names.VersionName(a.Version)]++
				got["cipher"+names.SuiteName(a.Cipher)]++
				got["certificate"+a.Cert]++
				if a.Group != 0 {
					got["group"+names.GroupName(a.Group)]++
				}
			}
		}
		out := site(x.Name, len(o.Clients), in)
		add := func(kind, key, name string) {
			out.Items = append(out.Items, auditItem{kind, name, got[kind+key], concern(kind, name)})
		}
		for _, v := range s.Usable() {
			add("version", names.VersionName(v), names.VersionName(v))
		}
		for _, g := range s.Groups {
			add("group", names.GroupName(g), names.GroupName(g))
		}
		for _, c := range s.Certs {
			add("certificate", c, verdict.CertName(c))
		}
		for _, c := range append(slices.Clone(s.Ciphers13), s.Ciphers...) {
			add("cipher", names.SuiteName(c), names.SuiteName(c))
		}
		out.Unused = unused(verdict.Unused(shapesOf(o), s))
		all = append(all, out)
	}
	return all, nil
}

// readRecord checks a signed record and sums it up.
func readRecord(file string) (auditRecord, []byte, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return auditRecord{}, nil, err
	}
	var rec struct {
		proof.Envelope
		Public proof.Public `json:"publicKey"`
	}
	if json.Unmarshal(b, &rec) != nil {
		return auditRecord{}, nil, fmt.Errorf("%s is not a signed record", file)
	}
	s, err := proof.Check(&rec.Envelope, rec.Public)
	if err != nil {
		return auditRecord{}, nil, fmt.Errorf("%s: %w", file, err)
	}
	var p struct {
		When    time.Time       `json:"when"`
		Results []report.Report `json:"results"`
	}
	if err := json.Unmarshal(s.Predicate, &p); err != nil {
		return auditRecord{}, nil, fmt.Errorf("%s: %w", file, err)
	}
	r := auditRecord{File: filepath.Base(file), Key: rec.Public.ID(), When: p.When.Format(time.DateOnly)}
	if len(s.Subject) > 0 {
		r.About = report.Clean(s.Subject[0].Name)
	}
	var lines []string
	for _, x := range p.Results {
		lines = append(lines, report.Clean(x.Site)+": "+x.Headline)
		r.Blocked = r.Blocked || x.Blocked
	}
	r.Result = strings.Join(lines, " ")
	return r, b, nil
}

func cmdAudit(_ context.Context, args []string) error {
	f := flags("audit", "Put together the evidence for a yearly review of encryption, such as PCI DSS 12.3.3: an inventory, what clients receive, and your signed rehearsals.\nUsage: curvefew audit nginx.conf --records records/ -o audit.zip")
	var c common
	c.add(f)
	out := f.String("o", "curvefew-audit.zip", "the file to write")
	records := f.String("records", "", "a folder of signed records (from rehearse --sign, or the dashboard)")
	by := f.String("by", "", "who did the review")
	purpose := f.String("purpose", "", "what these servers are for, such as \"card payments API\"")
	plain, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(plain) == 0 {
		return errors.New("audit needs at least one config")
	}
	key, err := signingKey()
	if err != nil {
		return err
	}
	doc := auditDoc{Made: time.Now().UTC().Format(time.DateOnly), By: *by, Version: version, Key: key.Public().ID()}
	files := map[string][]byte{}
	for i, file := range plain {
		text, err := readConfig(file)
		if err != nil {
			return err
		}
		o, err := c.options(file, text)
		if err != nil {
			return err
		}
		sites, err := auditSites(file, text, *purpose, o)
		if err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		doc.Sites = append(doc.Sites, sites...)
		b, err := inventory(text, o)
		if err != nil {
			return err
		}
		files[fmt.Sprintf("inventory/%d-%s.cdx.json", i+1, filepath.Base(file))] = b
	}
	for _, s := range doc.Sites {
		for _, i := range s.Items {
			if i.Note != "" {
				doc.Flagged++
			}
		}
	}
	if *records != "" {
		list, err := filepath.Glob(filepath.Join(*records, "*.json"))
		if err != nil {
			return err
		}
		for _, file := range list {
			r, b, err := readRecord(file)
			if err != nil {
				return err
			}
			files["records/"+r.File] = b
			doc.Records = append(doc.Records, r)
		}
		slices.SortFunc(doc.Records, func(a, b auditRecord) int { return strings.Compare(b.When, a.When) })
	}
	if p, err := project.Load(project.Name); err == nil {
		doc.Exceptions = p.Exceptions
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	page, err := template.New("audit").Funcs(template.FuncMap{"kind": kindName, "join": strings.Join}).Parse(auditPage)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if err := page.Execute(&b, doc); err != nil {
		return err
	}
	files["report.html"] = b.Bytes()

	// The signature covers the list of fingerprints, so it covers every file.
	var sums strings.Builder
	var all []string
	for n := range files {
		all = append(all, n)
	}
	slices.Sort(all)
	for _, n := range all {
		fmt.Fprintf(&sums, "%s  %s\n", proof.Digest(files[n]), n)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	env, err := key.Sign("SHA256SUMS", files["SHA256SUMS"], proof.Predicate{When: time.Now().UTC().Truncate(time.Second), Tool: "curvefew " + version, Results: []report.Report{}})
	if err != nil {
		return err
	}
	if files["SHA256SUMS.signed.json"], err = json.MarshalIndent(&signedRecord{env, key.Public()}, "", " "); err != nil {
		return err
	}
	var z bytes.Buffer
	w := zip.NewWriter(&z)
	for _, n := range append(all, "SHA256SUMS", "SHA256SUMS.signed.json") {
		to, err := w.Create(n)
		if err == nil {
			_, err = to.Write(files[n])
		}
		if err != nil {
			return err
		}
	}
	if err := errors.Join(w.Close(), os.WriteFile(*out, z.Bytes(), 0o644)); err != nil {
		return err
	}
	fmt.Printf("Wrote %s: %s, %s, signed with key %s.\nOpen report.html inside it. The parts only a person can answer are marked.\n", *out, plural(len(doc.Sites), "server", "servers"), plural(len(doc.Records), "checked record", "checked records"), doc.Key)
	return nil
}

func kindName(k string) string {
	return map[string]string{"version": "Protocol", "group": "Key exchange", "certificate": "Certificate", "cipher": "Cipher", "ssh-kex": "Key exchange", "ssh-host-key": "Host key", "ssh-cipher": "Cipher", "ssh-mac": "Integrity (MAC)"}[k]
}

/* ---------- what a live window proved ---------- */

// liveResult is what "ring start --results" writes and "rehearse --seen-live" reads.
type liveResult struct {
	Settings string         `json:"settings"` // SHA-256 of the new config the window was about
	When     time.Time      `json:"when"`
	Passed   map[string]int `json:"passed"` // clients by the fingerprint that HAProxy computes
	Failed   map[string]int `json:"failed"`
}

func saveLive(file, config string, when time.Time, passed, failed map[string]int) error {
	b, err := json.MarshalIndent(liveResult{proof.Digest([]byte(config)), when.UTC().Truncate(time.Second), passed, failed}, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(b, '\n'), 0o644)
}

// openLive reads results, and refuses them for any other version of the config.
func openLive(file, config string) (*liveResult, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var r liveResult
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s does not hold the results of a live window", file)
	}
	if d, _ := hex.DecodeString(r.Settings); len(d) != 32 || r.Settings != proof.Digest([]byte(config)) {
		return nil, fmt.Errorf("%s is about a different version of the new config", file)
	}
	return &r, nil
}
