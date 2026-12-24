// Package ring gives each client one live try on new settings, through HAProxy.
//
// HAProxy sits in front of two listeners, one with the old settings and one with the new. It reads the
// client's first message, which is not encrypted, and passes everything through untouched. A client is
// only tried if it has just worked on the old settings. If the try fails, its next connection goes back.
package ring

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
)

// Lua is the script HAProxy loads to see how each handshake ended.
//
//go:embed curvefew.lua
var Lua string

// Client states in HAProxy's table.
const (
	StateNew    = 0 // never seen to work
	StateReady  = 1 // worked on the old settings, may be tried
	StateTried  = 2 // had its one try
	StatePassed = 3 // worked on the new settings
)

// Lease is how long a window stays open without a sign of life from Curvefew.
const Lease = 12

// Plan says where things are.
type Plan struct {
	Listen    string // where clients connect
	Old, New  string // the two listeners, as host:port
	Socket    string // HAProxy's control socket, a path or an address
	Door      string // optional: an address that always has the new settings, for partners to try
	Dir       string // where HAProxy finds the script and the list
	Proxy     bool   // send the PROXY protocol, so the servers still see real addresses
	Protected []*hello.Shape
}

func (p Plan) check() error {
	all := map[string]string{"--listen": p.Listen, "--old": p.Old, "--new": p.New}
	if p.Door != "" {
		all["--test-door"] = p.Door
	}
	for name, a := range all {
		host, port, err := net.SplitHostPort(a)
		n, bad := strconv.Atoi(port)
		if err != nil || bad != nil || n < 1 || n > 65535 || strings.ContainsAny(host, " \t\n\"'\\#") {
			return fmt.Errorf("%s must be host:port, not %q", name, a)
		}
	}
	if strings.ContainsAny(p.Socket+p.Dir, " \t\n\"'\\#") {
		return fmt.Errorf("paths may not contain spaces or quotes")
	}
	return nil
}

func hexes(list []uint16) string {
	var out []string
	for _, v := range list {
		if v != names.Grease {
			out = append(out, fmt.Sprintf("%04X", v))
		}
	}
	return strings.Join(out, ":")
}

// ShapeKey is the same fingerprint the generated config computes, so the two can be compared.
func ShapeKey(s *hello.Shape) string {
	g, _ := s.Groups()
	sg, _ := s.Signatures()
	h := sha256.Sum256([]byte(hexes(s.Ciphers) + "|" + hexes(g) + "|" + hexes(sg)))
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

// ProtectedList is the file of clients that must never be tried.
func (p Plan) ProtectedList() string {
	var out []string
	for _, s := range p.Protected {
		out = append(out, ShapeKey(s))
	}
	slices.Sort(out)
	return strings.Join(append(slices.Compact(out), ""), "\n")
}

// Config writes the HAProxy file.
func (p Plan) Config() (string, error) {
	if err := p.check(); err != nil {
		return "", err
	}
	socket := p.Socket + " level admin"
	if strings.HasPrefix(p.Socket, "/") {
		socket = p.Socket + " mode 600 level admin"
	}
	send := ""
	if p.Proxy {
		send = " send-proxy-v2"
	}
	door := ""
	if p.Door != "" {
		door = `
# The partner test door: always the new settings, window or not. It never touches your live clients.
frontend test_door
    bind ` + p.Door + `
    default_backend new_settings
`
	}
	// The lookahead needs PCRE, which every packaged HAProxy has. be2hex keeps the numbers apart, and the regsub drops the random filler browsers add.
	field := func(name string) string {
		return `req.ssl_` + name + `,be2hex(:,2),regsub("(^|:)([0-9A-F])A\2A(?=:|$)","",g),regsub("^:","")`
	}
	return fmt.Sprintf(`# Made by Curvefew. HAProxy 3.2 or newer, built with Lua.
# While no window is open, every client gets the old settings.
global
    maxconn 20000
    tune.lua.bool-sample-conversion normal
    lua-load %[1]s/curvefew.lua
    stats socket %[2]s
    set-var proc.until int(0)

ring curvefew
    description "how each connection went"
    format raw
    maxlen 1024
    size 4m

defaults
    mode tcp
    log ring@curvefew format raw local0
    timeout connect 5s
    timeout client 1h
    timeout server 1h
    timeout tunnel 1h

backend clients
    stick-table type string len 65 size 1m expire 24h store gpt0,gpc0

frontend door
    bind %[3]s
    filter lua.curvefew
    tcp-request inspect-delay 5s
    tcp-request content set-var(sess.c) '%[6]s' if { req.ssl_hello_type 1 }
    tcp-request content set-var(sess.g) '%[7]s' if { req.ssl_hello_type 1 }
    tcp-request content set-var(sess.s) '%[8]s' if { req.ssl_hello_type 1 }
    tcp-request content set-var(sess.shape) 'var(sess.c),concat(|,sess.g,|),concat(,sess.s),sha2(256),hex' if { req.ssl_hello_type 1 }
    tcp-request content set-var(sess.from) 'src,ipmask(32,64)' if { req.ssl_hello_type 1 }
    tcp-request content set-var(sess.who) 'var(sess.from),concat(|,sess.shape),sha2(256),hex' if { req.ssl_hello_type 1 }
    tcp-request content track-sc0 var(sess.who) table clients if { req.ssl_hello_type 1 }

    tcp-request content set-var(sess.state) sc_get_gpt0(0,clients) if { req.ssl_hello_type 1 }

    # Used directly in a condition, the clock counts as "may still change" and HAProxy waits 5 seconds.
    tcp-request content set-var(sess.left) 'date,sub(proc.until)' if { req.ssl_hello_type 1 }
    tcp-request content set-var(sess.way) str(old) if { req.ssl_hello_type 1 }

    acl open      var(sess.left) -m int lt 0
    acl ready     var(sess.state) -m int eq %[9]d
    acl passed    var(sess.state) -m int eq %[10]d
    acl protected var(sess.shape) -m str -f %[1]s/protected.lst
    tcp-request content set-var(sess.way) str(new) if { req.ssl_hello_type 1 } open passed !protected
    # Counting and reading are one step here, so of many connections at the same instant exactly one is the try.
    tcp-request content set-var(sess.way) str(try) if { req.ssl_hello_type 1 } open ready !protected { sc_inc_gpc0(0,clients) eq 1 }
    tcp-request content sc-set-gpt0(0) %[11]d if { var(sess.way) -m str try }
    tcp-request content accept if { req.ssl_hello_type 1 }

    use_backend new_settings if { var(sess.way) -m str try new }
    default_backend old_settings
    # Asking for the byte count makes HAProxy write this at the end of the connection, not the start.
    log-format '{"way":"%%[var(sess.way)]","told":"%%[var(sess.told)]","result":"open","bytes":%%B,"who":"%%[var(sess.who)]","shape":"%%[var(sess.shape)]"}'

backend old_settings
    server old %[4]s%[12]s
backend new_settings
    server new %[5]s%[12]s
%[13]s`, p.Dir, socket, p.Listen, p.Old, p.New, field("cipherlist"), field("supported_groups"), field("sigalgs"), StateReady, StatePassed, StateTried, send, door), nil
}
