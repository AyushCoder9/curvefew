//go:build ignore

// Asks our own website what it answers each recorded program, for the security page. Curvefew's own site is
// the only address this may be used on.
//
//	go run lab/tools/self.go
package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"time"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/live"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

const host = "curvefew.vercel.app"

func main() {
	out := struct {
		Date    string   `json:"date"`
		Asked   int      `json:"asked"`
		In      int      `json:"in"`
		Quantum int      `json:"quantum"`
		Able    int      `json:"able"` // could use post-quantum keys
		Refused []string `json:"refused"`
	}{Date: time.Now().UTC().Format(time.DateOnly), Refused: []string{}}
	for _, c := range clients.Lab() {
		var o rules.Outcome
		err := context.DeadlineExceeded
		for try := 0; try < 4 && err != nil; try++ {
			d := net.Dialer{Timeout: 8 * time.Second}
			var conn net.Conn
			if conn, err = d.Dial("tcp", host+":443"); err == nil {
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				o, err = live.Ask(conn, c.Shape, host)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			log.Fatalf("%s: %v", c.Name, err)
		}
		out.Asked++
		if g, _ := c.Shape.Groups(); len(g) > 0 {
			for _, x := range g {
				if names.PostQuantum(x) {
					out.Able++
					break
				}
			}
		}
		if !o.OK {
			out.Refused = append(out.Refused, c.Name)
			continue
		}
		out.In++
		if names.PostQuantum(o.Group) {
			out.Quantum++
		}
	}
	b, _ := json.Marshal(out)
	if err := os.WriteFile("web/src/data/self.json", append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	log.Printf("%s", b)
}
