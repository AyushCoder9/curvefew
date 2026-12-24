package hello

import (
	"slices"

	"github.com/AyushCoder9/curvefew/internal/names"
)

// Offer is what a server's own log can say about a client.
type Offer struct {
	Negotiated uint16 // the version that was agreed
	Ciphers    []uint16
	Groups     []uint16
	Signatures []uint16
	KeysSent   []uint16 // empty when the log does not say
}

// FromLog rebuilds a shape from a log line. Two things are guesses: that a TLS 1.3 client also accepts
// 1.2 when it lists older ciphers, and, if the log does not say, that it sent a key for its first group.
func FromLog(o Offer) *Shape {
	s := &Shape{Record: 0x0301, Version: min(max(o.Negotiated, names.TLS10), names.TLS12), SessionID: 32, Ciphers: o.Ciphers, Compression: []byte{0}, HasExts: true}
	add := func(e Ext) { s.Exts = append(s.Exts, e) }
	add(Ext{Type: extServerName})
	add(Ext{Type: 23, Body: []byte{}})
	add(Ext{Type: extRenegotiation, Body: []byte{0}})
	if len(o.Groups) > 0 {
		add(Ext{Type: extPointFormats, Body: []byte{1, 0}})
		add(Ext{Type: extGroups, List: o.Groups})
	}
	if len(o.Signatures) > 0 {
		add(Ext{Type: extSignatures, List: o.Signatures})
	}
	modern := o.Negotiated == names.TLS13 || slices.ContainsFunc(o.Ciphers, func(c uint16) bool { return c>>8 == 0x13 })
	if !modern {
		return s
	}
	versions := []uint16{names.TLS13}
	if slices.ContainsFunc(o.Ciphers, func(c uint16) bool { x, ok := names.SuiteOf(c); return ok && x.Since != "TLSv1.3" }) {
		versions = append(versions, names.TLS12)
	}
	sent := o.KeysSent
	if len(sent) == 0 {
		i := slices.IndexFunc(o.Groups, func(g uint16) bool { return g != names.Grease })
		if i >= 0 {
			sent = o.Groups[i : i+1]
		}
	}
	add(Ext{Type: extVersions, List: versions})
	add(Ext{Type: 45, Body: []byte{1, 1}})
	add(Ext{Type: extKeyShare, List: sent})
	return s
}
