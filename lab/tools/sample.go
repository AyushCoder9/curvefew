//go:build ignore

// Writes the sample log for the demo: a made-up day at a made-up shop, using real programs.
//
//	go run lab/tools/sample.go > web/public/sample.log
package main

import (
	"fmt"
	"math/rand"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/names"
)

func main() {
	r := rand.New(rand.NewSource(7))
	share := map[string]int{"Chrome 161": 60, "Safari 27.2": 40, "Firefox 162": 9, "Node 24": 30, "Node 20": 22, "Python 3.12": 18, "Java 21": 15, "Java 8": 6, "PHP 8.1": 9, "PHP 7.2": 2, "curl 8.5.0": 5, "Go 1.24": 12, "Ruby 2.7": 3}
	who := map[string]string{"Java 8": "northwind-warehouse", "PHP 7.2": "corner-bakery", "Java 21": "city-bank"}
	var pool []clients.Client
	for _, c := range clients.Lab() {
		for range share[c.Name] {
			pool = append(pool, c)
		}
	}
	at := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	join := func(list []uint16, name func(uint16) string) string {
		var out []string
		for _, v := range list {
			if v == names.Grease {
				out = append(out, "0x0a0a")
			} else {
				out = append(out, name(v))
			}
		}
		return strings.Join(out, ":")
	}
	for range 600 {
		at = at.Add(time.Duration(r.Intn(288)) * time.Second)
		c := pool[r.Intn(len(pool))]
		g, _ := c.Shape.Groups()
		s, _ := c.Shape.Signatures()
		v := uint16(0)
		for _, x := range c.Shape.Versions() {
			if x != names.Grease {
				v = max(v, x)
			}
		}
		fmt.Printf(`{"curvefew":1,"t":"%s","p":"%s","c":"%s","g":"%s","s":"%s","n":"%d","who":"%s"}`+"\n",
			at.Format(time.RFC3339), strings.Replace(names.VersionName(v), "TLS ", "TLSv", 1), join(c.Shape.Ciphers, names.SuiteName), join(g, names.GroupName), join(s, names.SigName), 400+r.Intn(9000), who[c.Name])
	}
}
