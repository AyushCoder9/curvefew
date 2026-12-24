package hello

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/names"
)

// JA4 is the common public fingerprint of a client over TCP, as defined by FoxIO. Some hosts attach it to
// requests. It loses the order of ciphers and the groups, so it can recognise a client but not rebuild one.
func (s *Shape) JA4() string {
	version := uint16(0)
	for _, v := range s.Versions() {
		if v != names.Grease {
			version = max(version, v)
		}
	}
	v, ok := map[uint16]string{names.TLS13: "13", names.TLS12: "12", names.TLS11: "11", names.TLS10: "10"}[version]
	if !ok {
		v = "00"
	}
	hex4 := func(list []uint16) (out []string) {
		for _, c := range list {
			if c != names.Grease {
				out = append(out, fmt.Sprintf("%04x", c))
			}
		}
		return out
	}
	short := func(text string) string {
		if text == "" {
			return "000000000000"
		}
		h := sha256.Sum256([]byte(text))
		return hex.EncodeToString(h[:6])
	}
	name, alpn := "i", "00"
	var kinds []uint16
	count := 0
	for _, e := range s.Exts {
		if e.Type == names.Grease {
			continue
		}
		count++
		switch e.Type {
		case extServerName:
			name = "d"
			continue
		case extALPN:
			if len(e.Names) > 0 && e.Names[0] != "" {
				alpn = e.Names[0][:1] + e.Names[0][len(e.Names[0])-1:]
			}
			continue
		}
		kinds = append(kinds, e.Type)
	}
	ciphers, exts := hex4(s.Ciphers), hex4(kinds)
	n := len(ciphers)
	slices.Sort(ciphers)
	slices.Sort(exts)
	tail := strings.Join(exts, ",")
	if sigs, _ := s.Signatures(); len(sigs) > 0 && tail != "" {
		tail += "_" + strings.Join(hex4(sigs), ",")
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", v, name, min(n, 99), min(count, 99), alpn, short(strings.Join(ciphers, ",")), short(tail))
}
