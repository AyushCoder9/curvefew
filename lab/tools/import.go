//go:build ignore

// Turns lab/results into the client list inside the program and the Atlas on the website.
//
//	go run lab/tools/import.go
package main

import (
	"encoding/hex"
	"encoding/json"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

type result struct {
	Name, Library, Date, Server, Raw string
	Real                             map[string]bool
}

type atlas struct {
	Name     string          `json:"name"`
	Family   string          `json:"family"`
	Version  string          `json:"version"`
	Library  string          `json:"library"`
	Date     string          `json:"date"`
	Works    map[string]bool `json:"works"`
	Versions []string        `json:"versions"`
	Groups   []string        `json:"groups"`
}

// browser is what the demo needs to recognise a visitor and answer for them.
type browser struct {
	Name  string          `json:"name"`
	JA4   string          `json:"ja4"`
	Date  string          `json:"date"`
	Works map[string]bool `json:"works"`
}

// The same rules lab/run.py gives to nginx.
var lab = map[string]string{
	"legacy":                   "ssl_certificate p256; ssl_certificate rsa2048; ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; ssl_ciphers ALL:!aNULL:!eNULL:@SECLEVEL=0;",
	"modern-ciphers":           "ssl_certificate p256; ssl_certificate rsa2048; ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;",
	"p384-certificate":         "ssl_certificate p384;",
	"no-p256":                  "ssl_certificate p384; ssl_certificate rsa3072; ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;",
	"tls13-only":               "ssl_certificate p384; ssl_certificate rsa3072; ssl_protocols TLSv1.3;",
	"post-quantum-only":        "ssl_certificate p384; ssl_certificate rsa3072; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;",
	"post-quantum-certificate": "ssl_certificate mldsa65; ssl_protocols TLSv1.3;",
}

// The short list the demo and the home page use.
var starters = map[string]bool{
	"Python 3.6": true, "Python 3.9": true, "Python 3.12": true, "Python 3.14": true, "Node 12": true, "Node 16": true, "Node 20": true, "Node 24": true,
	"PHP 7.2": true, "PHP 8.1": true, "PHP 8.4": true, "Ruby 2.3": true, "Ruby 2.7": true, "Ruby 3.4": true, "Java 8": true, "Java 11": true, "Java 21": true, "Java 25": true, "Java 27": true,
	"curl 7.88.1": true, "curl 8.5.0": true, "curl 8.17.0": true, "OpenSSL (Alpine 3.12)": true, "OpenSSL (Alpine 3.17)": true, "OpenSSL (Alpine 3.20)": true, "OpenSSL (Alpine 3.23)": true,
}

var digits = regexp.MustCompile(`[0-9][0-9.]*`)

func natural(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range min(len(x), len(y)) {
		p, _ := strconv.Atoi(x[i])
		q, _ := strconv.Atoi(y[i])
		if p != q {
			return p - q
		}
	}
	return len(x) - len(y)
}

func write(path string, v any, indent string) {
	b, err := json.MarshalIndent(v, "", indent)
	if indent == "" {
		b, err = json.Marshal(v)
	}
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
}

// The same rules lab/ssh.py gives to OpenSSH.
var sshLab = map[string]string{
	"legacy": `KexAlgorithms +diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1
Ciphers +aes256-cbc,aes192-cbc,aes128-cbc,3des-cbc
MACs +hmac-md5
HostKeyAlgorithms +ssh-rsa`,
	"defaults":          "",
	"modern-ciphers":    "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
	"ed25519-only":      "HostKey /keys/ed25519",
	"post-quantum-only": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com",
	"ml-kem-only":       "KexAlgorithms mlkem768x25519-sha256",
}

type sshAtlas struct {
	Name    string          `json:"name"`
	Family  string          `json:"family"`
	Version string          `json:"version"`
	Date    string          `json:"date"`
	Works   map[string]bool `json:"works"`
	Kex     string          `json:"kex"` // what it agrees with a default OpenSSH server
	PQ      bool            `json:"pq"`
}

func sshPrograms() {
	files, _ := filepath.Glob("lab/ssh/*.json")
	var list []ssh.Program
	var pub []sshAtlas
	seen := map[string]bool{}
	asked, right := 0, 0
	for _, f := range files {
		var r struct {
			Name, Library, Date, Raw string
			Real                     map[string]bool
			Kex                      map[string]string
		}
		b, err := os.ReadFile(f)
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		if err != nil {
			log.Fatal(f, err)
		}
		raw, _ := hex.DecodeString(r.Raw)
		s, err := ssh.Parse(raw)
		if err != nil {
			log.Printf("skip %s: %v", r.Name, err)
			continue
		}
		for rule, text := range sshLab {
			settings, err := ssh.Read(text, "", nil)
			if err != nil {
				log.Fatal(err)
			}
			asked++
			if o := ssh.Predict(s, settings); o.OK == r.Real[rule] && o.Kex == r.Kex[rule] {
				right++
			} else {
				log.Printf("different: %s under %s: rules %v %s (%s), real program %v %s", r.Name, rule, o.OK, o.Kex, o.Why, r.Real[rule], r.Kex[rule])
			}
		}
		name := s.Name()
		if s.Software == "" || !strings.ContainsAny(s.Software, "0123456789") {
			name = r.Name
			if i := strings.Index(name, " ("); i > 0 {
				name = name[:i]
			}
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		at := strings.LastIndexByte(name, ' ') + 1
		family := strings.TrimSpace(name[:at])
		list = append(list, ssh.Program{Name: name, Family: family, Shape: s})
		pub = append(pub, sshAtlas{name, family, name[at:], r.Date, r.Real, ssh.Short(r.Kex["defaults"]), ssh.PostQuantum(r.Kex["defaults"])})
	}
	number := func(v string) string { return digits.FindString(v) }
	slices.SortFunc(list, func(a, b ssh.Program) int {
		if c := strings.Compare(strings.ToLower(a.Family), strings.ToLower(b.Family)); c != 0 {
			return c
		}
		return natural(number(a.Name[len(a.Family):]), number(b.Name[len(b.Family):]))
	})
	slices.SortFunc(pub, func(a, b sshAtlas) int {
		if c := strings.Compare(strings.ToLower(a.Family), strings.ToLower(b.Family)); c != 0 {
			return c
		}
		return natural(number(b.Version), number(a.Version))
	})
	write("internal/ssh/programs.json", list, "")
	write("web/src/data/ssh.json", pub, "")
	log.Printf("%d SSH programs. Predictions match the real program %d of %d times", len(list), right, asked)
}

func main() {
	files, _ := filepath.Glob("lab/results/*.json")
	var list []clients.Client
	var pub []atlas
	var browsers []browser
	var rows []string
	taken := map[string]int{}
	asked, right := 0, 0
	for _, f := range files {
		var r result
		b, err := os.ReadFile(f)
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		if err != nil {
			log.Fatal(f, err)
		}
		raw, _ := hex.DecodeString(r.Raw)
		s, err := hello.Parse(raw)
		if err != nil {
			log.Printf("skip %s: %v", r.Name, err)
			continue
		}
		for rule, lines := range lab {
			sites, err := nginx.Parse("server { listen 1 ssl; "+lines+" }", nginx.KindFromName)
			if err != nil {
				log.Fatal(err)
			}
			asked++
			if o := rules.Predict(s, &sites[0].Settings); o.OK == r.Real[rule] {
				right++
			} else {
				log.Printf("different: %s under %s: rules %v (%s), real program %v", r.Name, rule, o.OK, o.Why, r.Real[rule])
			}
		}
		family, rest, _ := strings.Cut(r.Name, " ")
		starter := starters[r.Name]
		if strings.HasPrefix(rest, "(") { // named after the image, so use the library's own version
			r.Name = family + " " + digits.FindString(strings.TrimPrefix(r.Library, family))
			if x := regexp.MustCompile(family + ` ([0-9.]+[a-z]?)`).FindStringSubmatch(r.Library); x != nil {
				r.Name = family + " " + x[1]
			}
		}
		if i, ok := taken[r.Name]; ok { // two images with the same version
			list[i].Starter = list[i].Starter || starter
			continue
		}
		taken[r.Name] = len(list)
		list = append(list, clients.Client{ID: s.ID(), Name: r.Name, Family: family, Starter: starter, Shape: s})
		row := ""
		for _, rule := range []string{"legacy", "p384-certificate", "tls13-only", "post-quantum-only"} {
			row += map[bool]string{true: "Y", false: "."}[r.Real[rule]]
		}
		rows = append(rows, row)
		a := atlas{Name: r.Name, Family: family, Version: digits.FindString(r.Name), Library: r.Library, Date: r.Date, Works: r.Real}
		for _, v := range s.Versions() {
			if v >= names.TLS10 {
				a.Versions = append(a.Versions, names.VersionName(v))
			}
		}
		g, _ := s.Groups()
		for _, x := range g {
			if x != names.Grease {
				a.Groups = append(a.Groups, names.GroupName(x))
			}
		}
		pub = append(pub, a)
		if family == "Chrome" || family == "Firefox" || family == "Safari" {
			browsers = append(browsers, browser{r.Name, s.JA4(), r.Date, r.Real})
		}
	}
	var houses [][2]string
	for i, c := range list {
		if c.Starter {
			houses = append(houses, [2]string{c.Name, rows[i]})
		}
	}
	slices.SortFunc(list, func(a, b clients.Client) int {
		if c := strings.Compare(strings.ToLower(a.Family), strings.ToLower(b.Family)); c != 0 {
			return c
		}
		return natural(digits.FindString(a.Name), digits.FindString(b.Name))
	})
	slices.SortFunc(pub, func(a, b atlas) int {
		if c := strings.Compare(strings.ToLower(a.Family), strings.ToLower(b.Family)); c != 0 {
			return c
		}
		return natural(b.Version, a.Version)
	})
	write("internal/clients/clients.json", list, "")
	write("web/src/data/atlas.json", pub, "")
	write("web/src/data/browsers.json", browsers, "")
	rand.New(rand.NewSource(4)).Shuffle(len(houses), func(i, j int) { houses[i], houses[j] = houses[j], houses[i] })
	write("web/src/data/houses.json", houses, "")
	kinds := map[string]bool{}
	for _, c := range list {
		kinds[c.ID] = true
	}
	sshPrograms()
	log.Printf("%d programs, %d different shapes. Predictions match the real program %d of %d times", len(list), len(kinds), right, asked)
}
