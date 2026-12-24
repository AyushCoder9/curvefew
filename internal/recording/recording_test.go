package recording

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/clients"
)

func TestKeepsNoLabelsAndSurvivesSaving(t *testing.T) {
	f := New()
	key := []byte("0123456789abcdef0123456789abcdef")
	c := clients.Starters()[0]
	who := Scramble(key, "northwind")
	f.Add(c.Shape, who, true, false, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	f.Add(clients.Starters()[1].Shape, "", false, false, time.Time{})
	path := filepath.Join(t.TempDir(), "c.json")
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}
	g, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	list, skipped := g.Report(map[string]string{who: "Northwind"}, false)
	if len(list) != 1 || skipped != 1 || !strings.HasPrefix(list[0].Name, "Northwind (Looks like ") {
		t.Errorf("got %+v, skipped %d", list, skipped)
	}
	if strings.Contains(who, "northwind") || Scramble([]byte("another key"), "northwind") == who {
		t.Error("the label is readable or does not depend on the key")
	}
}

func TestLimit(t *testing.T) {
	f := New()
	s := *clients.Starters()[0].Shape
	for i := range MaxShapes + 5 {
		x := s
		x.Ciphers = []uint16{uint16(i), uint16(i >> 16), 7}
		f.Add(&x, "", true, false, time.Time{})
	}
	if len(f.Clients) != MaxShapes || f.Overflow != 5 {
		t.Errorf("%d clients, %d over", len(f.Clients), f.Overflow)
	}
}
