package ring

import (
	"math/rand"
	"testing"
)

func run(r *rand.Rand, rate float64, most int) (tries, fails int, stopped bool) {
	b := NewBet(0.005, 1000)
	for tries = 1; tries <= most; tries++ {
		bad := r.Float64() < rate
		if bad {
			fails++
		}
		if b.Add(bad) {
			return tries, fails, true
		}
	}
	return most, fails, false
}

func TestBetRarelyStopsWithoutReason(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	const windows = 4000
	stopped := 0
	for range windows {
		if _, _, s := run(r, 0.005, 5000); s {
			stopped++
		}
	}
	t.Logf("stopped %d of %d healthy windows", stopped, windows)
	if stopped > windows/1000*3 {
		t.Errorf("stopped %d of %d healthy windows", stopped, windows)
	}
}

func TestBetStopsQuickly(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for _, c := range []struct {
		rate float64
		fail int
	}{{0.05, 14}, {0.2, 8}, {1, 2}} {
		worst := 0
		for range 300 {
			_, f, s := run(r, c.rate, 20000)
			if !s {
				t.Fatalf("never stopped at %v", c.rate)
			}
			worst += f
		}
		if avg := worst / 300; avg > c.fail {
			t.Errorf("rate %v: %d failures on average before it stopped", c.rate, avg)
		}
	}
}
