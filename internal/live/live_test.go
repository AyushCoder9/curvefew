package live

import (
	"encoding/json"
	"math/rand"
	"slices"
	"testing"

	"github.com/AyushCoder9/curvefew/internal/certs"
	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

func some[T any](r *rand.Rand, from []T) []T {
	l := slices.Clone(from)
	r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return l[:1+r.Intn(len(l))]
}

// The browser demo runs a real Go server. Its answers must match the rules for Go servers.
func TestRulesAgreeWithGo(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	lab := clients.Lab()
	asked, wrong, off := 0, 0, 0
	for range 120 {
		s := rules.Settings{Versions: []uint16{names.TLS12, names.TLS13}, Certs: some(r, []string{rules.CertP256, rules.CertRSA2048, rules.CertMLDSA65, rules.CertP384}),
			Groups: some(r, []uint16{29, 23, 24, 25, 4588, 4587, 4589}), Ciphers: some(r, []uint16{0xC02B, 0xC02F, 0xC030, 0xCCA9, 0xC013, 0x009C}), Ciphers13: rules.Default13, SecLevel: 2}
		if r.Intn(3) == 0 {
			s.Versions = s.Versions[1:]
		}
		g := GoSettings(s)
		pair, err := certs.TLS(s.Certs)
		if err != nil {
			t.Fatal(err)
		}
		server := GoServer(s, pair)
		for range 30 {
			var c hello.Shape
			j, _ := json.Marshal(lab[r.Intn(len(lab))].Shape)
			_ = json.Unmarshal(j, &c)
			if r.Intn(3) > 0 {
				groups := some(r, []uint16{29, 23, 24, 4588, 4589})
				for i, e := range c.Exts {
					switch e.Type {
					case 10:
						c.Exts[i].List = groups
					case 51:
						c.Exts[i].List = groups[:1]
					case 13:
						c.Exts[i].List = some(r, []uint16{0x0403, 0x0503, 0x0804, 0x0401, 0x0905})
					}
				}
			}
			got, err := AskGo(server, &c, certs.Host)
			if err != nil {
				t.Fatal(err)
			}
			want := rules.Predict(&c, &g)
			asked++
			if got.OK != want.OK {
				wrong++
				if wrong < 6 {
					gr, _ := c.Groups()
					sg, _ := c.Signatures()
					t.Logf("rules %+v go %+v versions=%x groups=%v sigs=%x server %x %v %v %x", want, got, c.Versions(), gr, sg, g.Versions, g.Groups, g.Certs, g.Ciphers)
				}
			} else if got.OK && (got.Group != want.Group || got.Retry != want.Retry || got.Version != want.Version) {
				off++
				if off < 4 {
					gr, _ := c.Groups()
					ks, _ := c.KeysSent()
					t.Logf("detail: rules %+v go %+v client %v sent %v server %v", want, got, gr, ks, g.Groups)
				}
			}
		}
	}
	t.Logf("%d handshakes, %d wrong verdicts, %d wrong details", asked, wrong, off)
	if wrong > 0 || off > 0 {
		t.Fail()
	}
}
