package ring

import "math"

// Bet decides when to stop. It bets that failures are more common than normal. Each failure makes the
// bet worth more, each success less. If nothing is wrong, the chance that it ever reaches Limit is below
// one in Limit, however often you look (Ville's inequality).
type Bet struct {
	Normal float64 // the failure rate to expect when nothing is wrong
	Limit  float64
	logs   [len(guesses)]float64
}

// Failure rates the bet is spread over.
var guesses = [...]float64{0.01, 0.02, 0.05, 0.1, 0.25, 0.5}

// NewBet starts a bet.
func NewBet(normal, limit float64) *Bet { return &Bet{Normal: normal, Limit: limit} }

// Add takes one result and says whether to stop.
func (b *Bet) Add(failed bool) bool {
	for i, q := range guesses {
		q = max(q, 2*b.Normal)
		if failed {
			b.logs[i] += math.Log(q / b.Normal)
		} else {
			b.logs[i] += math.Log((1 - q) / (1 - b.Normal))
		}
	}
	return b.Worth() >= b.Limit
}

// Worth is what the bet is worth now. It starts at 1.
func (b *Bet) Worth() float64 {
	top := math.Inf(-1)
	for _, l := range b.logs {
		top = max(top, l)
	}
	sum := 0.0
	for _, l := range b.logs {
		sum += math.Exp(l - top)
	}
	return math.Exp(min(top, 700)) * sum / float64(len(b.logs))
}
