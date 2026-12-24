// Package project reads curvefew.yml, the file a team keeps next to its server configs.
package project

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

// File is curvefew.yml.
type File struct {
	Clients    string            `yaml:"clients"` // a recording. Empty means the built-in programs
	Configs    []Config          `yaml:"configs"`
	Certs      map[string]string `yaml:"certificates"`
	Partners   map[string]string `yaml:"partners"` // scrambled label to a readable name
	Exceptions []Exception       `yaml:"exceptions"`
	Freeze     []string          `yaml:"freeze"` // days without live windows, as 2026-12-24 or 2026-12-24..2027-01-02
}

// Config is one server file to watch.
type Config struct {
	Path   string `yaml:"path"`
	Server string `yaml:"server"`
	Image  string `yaml:"image"`
}

// Exception lets one known problem through until a date.
type Exception struct {
	Site   string `yaml:"site"`   // empty means any
	Client string `yaml:"client"` // a name, or part of one
	Allow  string `yaml:"allow"`  // locked-out or weaker
	Until  string `yaml:"until"`
	Why    string `yaml:"why"`
}

// Name is the file we look for.
const Name = "curvefew.yml"

// Load reads and checks the file.
func Load(file string) (*File, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	var f File
	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(f.Configs) == 0 {
		return nil, fmt.Errorf("%s lists no configs", file)
	}
	for _, c := range f.Configs {
		if c.Path == "" || path.IsAbs(c.Path) || strings.HasPrefix(path.Clean(c.Path), "..") || strings.HasPrefix(c.Path, "-") {
			return nil, fmt.Errorf("%s: %q must be a path inside the repository", file, c.Path)
		}
	}
	for i, e := range f.Exceptions {
		switch {
		case e.Client == "" || e.Why == "":
			return nil, fmt.Errorf("%s: exception %d needs a client and a why", file, i+1)
		case e.Allow != string(verdict.LockedOut) && e.Allow != string(verdict.Weaker):
			return nil, fmt.Errorf("%s: exception %d must allow locked-out or weaker", file, i+1)
		}
		if _, err := time.Parse(time.DateOnly, e.Until); err != nil {
			return nil, fmt.Errorf("%s: exception %d needs an end date like 2027-03-01", file, i+1)
		}
	}
	for _, r := range f.Freeze {
		if _, _, err := span(r); err != nil {
			return nil, fmt.Errorf("%s: freeze %w", file, err)
		}
	}
	return &f, nil
}

func span(r string) (from, to string, err error) {
	from, to, ok := strings.Cut(r, "..")
	if !ok {
		to = from
	}
	_, e1 := time.Parse(time.DateOnly, from)
	_, e2 := time.Parse(time.DateOnly, to)
	if e1 != nil || e2 != nil || to < from {
		return "", "", fmt.Errorf("%q must look like 2026-12-24 or 2026-12-24..2027-01-02", r)
	}
	return from, to, nil
}

// Frozen returns the freeze that covers any part of the time between two moments, or an empty string.
func (f *File) Frozen(from, to time.Time) string {
	a, b := from.Format(time.DateOnly), to.Format(time.DateOnly)
	for _, r := range f.Freeze {
		if start, end, err := span(r); err == nil && start <= b && end >= a {
			return r
		}
	}
	return ""
}

// Apply removes what an unexpired exception covers. It returns what it let through and what has expired.
func (f *File) Apply(rs []report.Report, today time.Time) (allowed, expired []string) {
	day := today.UTC().Format(time.DateOnly)
	for i := range rs {
		r := &rs[i]
		left := 0
		for _, row := range r.Rows {
			if row.Kind != verdict.LockedOut && row.Kind != verdict.Weaker {
				continue
			}
			covered := false
			for _, e := range f.Exceptions {
				if e.Site != "" && e.Site != r.Site || e.Allow != string(row.Kind) || !strings.Contains(strings.ToLower(row.Name), strings.ToLower(e.Client)) {
					continue
				}
				if day > e.Until {
					expired = append(expired, fmt.Sprintf("%s on %s: the exception ended on %s", row.Name, r.Site, e.Until))
					continue
				}
				covered = true
				allowed = append(allowed, fmt.Sprintf("%s on %s, until %s: %s", row.Name, r.Site, e.Until, e.Why))
			}
			if !covered {
				left++
			}
		}
		if len(r.Rows) > 0 {
			r.Blocked = left > 0
		}
	}
	return allowed, expired
}

// ErrNone means there is no project file.
var ErrNone = errors.New("there is no " + Name + " here. Make one with: curvefew init")
