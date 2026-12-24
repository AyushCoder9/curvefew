// Package recording is the file that remembers which clients a server has. It holds abilities and
// counts. It never holds an address, a site name or a key.
package recording

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

// Limits keep a flood of made-up clients from filling the disk.
const (
	MaxShapes = 20000
	maxFile   = 64 << 20
)

// Client is one kind of program, and optionally one partner using it.
type Client struct {
	ID       string       `json:"id"`
	Who      string       `json:"who,omitempty"` // a scrambled label from the person's own log
	Seen     int          `json:"seen"`
	Finished int          `json:"finished"` // connections that completed and carried data
	First    string       `json:"first,omitempty"`
	Last     string       `json:"last,omitempty"`
	Days     []string     `json:"days,omitempty"`
	Partial  bool         `json:"partial,omitempty"` // rebuilt from a log line, so some details are assumed
	Shape    *hello.Shape `json:"shape,omitempty"`
	SSH      *ssh.Shape   `json:"ssh,omitempty"`    // set instead of Shape for an SSH client
	Sent     [2]int       `json:"sent,omitzero"`    // how much of Seen and Finished the dashboard already has
	Sending  [2]int       `json:"sending,omitzero"` // the same, once the pending batch has arrived
}

// File is a whole recording.
type File struct {
	Version  int                `json:"version"`
	Clients  []*Client          `json:"clients"`
	Overflow int                `json:"overflow,omitempty"` // connections from shapes past the limit
	SentTo   string             `json:"sentTo,omitempty"`   // which connection to a dashboard the counts went to
	Pending  int64              `json:"pending,omitempty"`  // number of a batch that may or may not have arrived
	index    map[string]*Client `json:"-"`
}

// New returns an empty recording.
func New() *File { return &File{Version: 1, index: map[string]*Client{}} }

// Add counts one TLS connection.
func (f *File) Add(s *hello.Shape, who string, finished, partial bool, when time.Time) {
	f.add(Client{ID: s.ID(), Who: who, Shape: s, Partial: partial}, finished, when)
}

// AddSSH counts one SSH connection.
func (f *File) AddSSH(s *ssh.Shape, finished bool, when time.Time) {
	f.add(Client{ID: s.ID(), SSH: s}, finished, when)
}

func (f *File) add(n Client, finished bool, when time.Time) {
	key := n.ID + "|" + n.Who
	c := f.index[key]
	if c == nil {
		if len(f.Clients) >= MaxShapes {
			f.Overflow++
			return
		}
		c = &n
		f.index[key] = c
		f.Clients = append(f.Clients, c)
	}
	c.Seen++
	if finished {
		c.Finished++
	}
	if when.IsZero() {
		return
	}
	day := when.UTC().Format(time.DateOnly)
	if c.First == "" || day < c.First {
		c.First = day
	}
	c.Last = max(c.Last, day)
	if i, ok := slices.BinarySearch(c.Days, day); !ok {
		c.Days = slices.Insert(c.Days, i, day)
	}
}

// ReportSSH turns the recording into SSH clients to rehearse, like Report.
func (f *File) ReportSSH(everyone bool) (use []report.SSHClient, skipped int) {
	for _, c := range f.Clients {
		if c.SSH == nil {
			continue
		}
		if c.Finished == 0 && !everyone {
			skipped++
			continue
		}
		family, _, _ := strings.Cut(c.SSH.Name(), " ")
		use = append(use, report.SSHClient{Program: ssh.Program{Name: c.SSH.Name(), Family: family, Shape: c.SSH}, Count: max(c.Finished, c.Seen)})
	}
	return use, skipped
}

// Read loads a recording.
func Read(r io.Reader) (*File, error) {
	f := New()
	if err := json.NewDecoder(io.LimitReader(r, maxFile)).Decode(f); err != nil {
		return nil, fmt.Errorf("this is not a Curvefew recording: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("recording version %d is newer than this program understands", f.Version)
	}
	for _, c := range f.Clients {
		if c == nil || c.Shape == nil && c.SSH == nil {
			return nil, errors.New("the recording has a client without abilities")
		}
		f.index[c.ID+"|"+c.Who] = c
	}
	return f, nil
}

// Open loads a recording from disk.
func Open(path string) (*File, error) {
	r, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return Read(r)
}

// Save writes the file in one step, so a crash cannot leave half of it.
func (f *File) Save(path string) error {
	slices.SortStableFunc(f.Clients, func(a, b *Client) int {
		return cmp.Or(b.Finished-a.Finished, b.Seen-a.Seen, cmp.Compare(a.ID+a.Who, b.ID+b.Who))
	})
	b, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".curvefew-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(b, '\n'))
	if err = errors.Join(err, tmp.Chmod(0o600), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Scramble turns a partner's label into something only the holder of the key can match.
func Scramble(key []byte, label string) string {
	if label == "" || label == "-" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	return hex.EncodeToString(m.Sum(nil)[:9])
}

// Report turns the recording into clients to rehearse. Those that never finished a connection are
// scanners and broken probes, so they are left out unless asked for.
func (f *File) Report(partners map[string]string, everyone bool) (use []report.Client, skipped int) {
	name := Namer()
	for _, c := range f.Clients {
		if c.Shape == nil {
			continue
		}
		if c.Finished == 0 && !everyone {
			skipped++
			continue
		}
		r := report.Client{ID: c.ID, Count: max(c.Finished, c.Seen), Shape: c.Shape}
		r.Name, r.Family = name(c)
		if c.Who != "" {
			who := partners[c.Who]
			if who == "" {
				who = c.Who[:min(6, len(c.Who))]
			}
			r.Name = who + " (" + r.Name + ")"
		}
		use = append(use, r)
	}
	return use, skipped
}

// Namer says which known programs a client looks like.
func Namer() func(*Client) (name, family string) {
	lab, logged := map[string][]clients.Client{}, map[string][]clients.Client{}
	for _, c := range clients.Lab() {
		lab[c.ID] = append(lab[c.ID], c)
		a := abilities(c.Shape)
		logged[a] = append(logged[a], c)
	}
	return func(c *Client) (string, string) {
		if c.SSH != nil {
			return c.SSH.Name(), "SSH"
		}
		same := lab[c.ID]
		if c.Partial {
			same = logged[abilities(c.Shape)]
		}
		if len(same) == 0 {
			return "Unknown client " + c.ID[:min(6, len(c.ID))], ""
		}
		return "Looks like " + oneOf(same), same[0].Family
	}
}

// oneOf names programs that cannot be told apart. The list is in order of family and version.
func oneOf(same []clients.Client) string {
	var parts []string
	for i := 0; i < len(same); {
		j := i
		for j+1 < len(same) && same[j+1].Family == same[i].Family {
			j++
		}
		name := same[i].Name
		if j > i {
			name += " to " + strings.TrimPrefix(same[j].Name, same[j].Family+" ")
		}
		parts = append(parts, name)
		i = j + 1
	}
	if len(parts) > 2 {
		return parts[0] + " and others"
	}
	return strings.Join(parts, " or ")
}

// abilities is the part of a client that a server log also has.
func abilities(s *hello.Shape) string {
	g, _ := s.Groups()
	sg, _ := s.Signatures()
	real := func(list []uint16) (out []uint16) {
		for _, v := range list {
			if v != names.Grease {
				out = append(out, v)
			}
		}
		return out
	}
	return fmt.Sprint(real(s.Ciphers), real(g), real(sg))
}
