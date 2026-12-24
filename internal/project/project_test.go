package project

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

func load(t *testing.T, text string) (*File, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), Name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestRefusesBadFiles(t *testing.T) {
	for name, text := range map[string]string{
		"outside the repository": "configs: [{path: ../../etc/passwd}]",
		"absolute path":          "configs: [{path: /etc/passwd}]",
		"looks like an option":   "configs: [{path: --output=x}]",
		"no configs":             "clients: x.json",
		"misspelled key":         "configs: [{path: a.conf}]\nexeptions: []",
		"no reason":              "configs: [{path: a.conf}]\nexceptions: [{client: x, allow: weaker, until: 2027-01-01}]",
		"no end":                 "configs: [{path: a.conf}]\nexceptions: [{client: x, allow: weaker, why: y}]",
		"allows everything":      "configs: [{path: a.conf}]\nexceptions: [{client: x, allow: all, until: 2027-01-01, why: y}]",
		"freeze without a day":   "configs: [{path: a.conf}]\nfreeze: [Diwali]",
		"freeze backwards":       "configs: [{path: a.conf}]\nfreeze: [2027-01-02..2026-12-24]",
	} {
		if _, err := load(t, text); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExceptions(t *testing.T) {
	f, err := load(t, "configs: [{path: a.conf}]\nexceptions: [{client: java 8, allow: locked-out, until: 2027-03-01, why: y}]")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		row     report.Row
		day     string
		blocked bool
	}{
		{report.Row{Name: "Java 8", Kind: verdict.LockedOut}, "2027-03-01", false},
		{report.Row{Name: "Java 8", Kind: verdict.LockedOut}, "2027-03-02", true},
		{report.Row{Name: "Java 8", Kind: verdict.Weaker}, "2027-01-01", true},
		{report.Row{Name: "Java 7", Kind: verdict.LockedOut}, "2027-01-01", true},
	} {
		day, _ := time.Parse(time.DateOnly, c.day)
		rs := []report.Report{{Rows: []report.Row{c.row}, Blocked: true}}
		f.Apply(rs, day)
		if rs[0].Blocked != c.blocked {
			t.Errorf("%s on %s: blocked=%v", c.row.Name, c.day, rs[0].Blocked)
		}
	}
}

func TestFreeze(t *testing.T) {
	f, err := load(t, "configs: [{path: a.conf}]\nfreeze: [2026-12-24..2027-01-02, 2027-03-31]")
	if err != nil {
		t.Fatal(err)
	}
	for start, want := range map[string]bool{"2026-12-23T20:00": false, "2026-12-23T23:30": true, "2026-12-30T12:00": true, "2027-01-02T23:59": true, "2027-01-03T00:00": false, "2027-03-31T01:00": true} {
		a, _ := time.Parse("2006-01-02T15:04", start)
		if got := f.Frozen(a, a.Add(time.Hour)) != ""; got != want {
			t.Errorf("%s: frozen=%v", start, got)
		}
	}
}
