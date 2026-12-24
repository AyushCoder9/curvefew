// Package intake reads clients from a server's own log.
package intake

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/recording"
)

// NGINXLine is what to paste into the http block. Every line is one JSON object.
const NGINXLine = `log_format curvefew escape=json
  '{"curvefew":1,"t":"$time_iso8601","p":"$ssl_protocol","c":"$ssl_ciphers",'
  '"g":"$ssl_curves","s":"$ssl_sigalgs","n":"$bytes_sent","who":"$http_x_partner_id"}';
access_log /var/log/nginx/curvefew.log curvefew;`

// HAProxyLine is what to paste into a frontend that terminates TLS (HAProxy 3.2 or newer).
const HAProxyLine = `tcp-request inspect-delay 5s
tcp-request content set-var(sess.cf_c) req.ssl_cipherlist,hex if { req.ssl_hello_type 1 }
tcp-request content set-var(sess.cf_g) req.ssl_supported_groups,hex if { req.ssl_hello_type 1 }
tcp-request content set-var(sess.cf_s) req.ssl_sigalgs,hex if { req.ssl_hello_type 1 }
tcp-request content set-var(sess.cf_k) req.ssl_keyshare_groups,hex if { req.ssl_hello_type 1 }
tcp-request content accept if { req.ssl_hello_type 1 }
log-format '{"curvefew":1,"t":"%[date,ltime(%Y-%m-%dT%H:%M:%S+00:00)]","hc":"%[var(sess.cf_c)]","hg":"%[var(sess.cf_g)]","hs":"%[var(sess.cf_s)]","hk":"%[var(sess.cf_k)]","n":"%B"}'`

type line struct {
	Mark int    `json:"curvefew"`
	T    string `json:"t"`
	P    string `json:"p"`
	C    string `json:"c"`
	G    string `json:"g"`
	S    string `json:"s"`
	N    string `json:"n"`
	Who  string `json:"who"`
	HC   string `json:"hc"`
	HG   string `json:"hg"`
	HS   string `json:"hs"`
	HK   string `json:"hk"`
}

// Result says how a log went.
type Result struct {
	Lines, Used, Skipped int
	NoSignatures         bool // the server is too old to log them
}

const maxLine = 64 << 10

// Log adds every usable line to the recording.
func Log(r io.Reader, into *recording.File, key []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16<<10), maxLine)
	for sc.Scan() {
		text := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(text, '{'); i > 0 { // syslog puts a prefix in front
			text = text[i:]
		}
		if text == "" {
			continue
		}
		res.Lines++
		var l line
		if json.Unmarshal([]byte(text), &l) != nil || l.Mark != 1 {
			res.Skipped++
			continue
		}
		o, ok := l.offer()
		if !ok {
			res.Skipped++ // plain HTTP, or a resumed session that lists nothing
			continue
		}
		res.NoSignatures = res.NoSignatures || len(o.Signatures) == 0 && o.Negotiated >= names.TLS12
		when, _ := time.Parse(time.RFC3339, l.T)
		into.Add(hello.FromLog(o), recording.Scramble(key, l.Who), l.N != "" && l.N != "0" && l.N != "-", true, when)
		res.Used++
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("line %d: %w", res.Lines+1, err)
	}
	return res, nil
}

func (l line) offer() (hello.Offer, bool) {
	if l.HC != "" {
		o := hello.Offer{Ciphers: numbers(l.HC), Groups: numbers(l.HG), Signatures: numbers(l.HS), KeysSent: numbers(l.HK)}
		for _, c := range o.Ciphers {
			if c>>8 == 0x13 {
				o.Negotiated = names.TLS13
			}
		}
		o.Negotiated = max(o.Negotiated, names.TLS12)
		return o, len(o.Ciphers) > 0
	}
	v, ok := names.Version(l.P)
	if !ok || l.C == "" {
		return hello.Offer{}, false
	}
	return hello.Offer{Negotiated: v, Ciphers: list(l.C, names.SuiteCode), Groups: list(l.G, names.Group), Signatures: list(l.S, names.Sig)}, true
}

func list(text string, look func(string) (uint16, bool)) []uint16 {
	var out []uint16
	for _, w := range strings.Split(text, ":") {
		if c, ok := look(w); ok {
			if names.IsGrease(c) {
				c = names.Grease
			}
			out = append(out, c)
		}
	}
	return out
}

func numbers(h string) []uint16 {
	b, err := hex.DecodeString(h)
	if err != nil || len(b)%2 != 0 {
		return nil
	}
	var out []uint16
	for i := 0; i < len(b); i += 2 {
		v := uint16(b[i])<<8 | uint16(b[i+1])
		if names.IsGrease(v) {
			v = names.Grease
		}
		out = append(out, v)
	}
	return out
}
