package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/recording"
)

// Whatever goes wrong between sending and hearing back, the dashboard's total must end up right.
func TestCountsAreSentOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	rec := recording.New()
	total, seen := map[string]int{}, map[int64]bool{}
	arrive := func(b *batch) { // the dashboard ignores a batch number it has had
		if !seen[b.Batch] {
			seen[b.Batch] = true
			for _, r := range b.Rows {
				total[r.Hash] += r.Seen
			}
		}
	}
	reload := func() {
		if err := rec.Save(path); err != nil {
			t.Fatal(err)
		}
		var err error
		if rec, err = recording.Open(path); err != nil {
			t.Fatal(err)
		}
	}
	add := func(n int) {
		for i := range n {
			rec.Add(clients.Lab()[i%7].Shape, "", true, false, time.Now())
		}
	}
	add(20)
	b, _ := nextBatch(rec, "one")
	reload()
	arrive(b) // it arrived, but the answer was lost and the program restarted
	add(9)
	time.Sleep(2 * time.Millisecond)
	again, done := nextBatch(rec, "one")
	if again.Batch != b.Batch {
		t.Error("a retry must keep its number")
	}
	arrive(again)
	done()
	reload()
	for {
		time.Sleep(2 * time.Millisecond)
		b, done := nextBatch(rec, "one")
		if b == nil {
			break
		}
		arrive(b)
		done()
	}
	sum := 0
	for _, n := range total {
		sum += n
	}
	if sum != 29 {
		t.Errorf("the dashboard counted %d of 29", sum)
	}
	if b, _ := nextBatch(rec, "two"); b == nil || len(b.Rows) != len(rec.Clients) {
		t.Error("a new connection should get everything")
	}
}
