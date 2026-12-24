// Package names maps TLS numbers to the names people write in config files, and back.
package names

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Suite is one cipher suite as OpenSSL describes it.
type Suite struct {
	Code  uint16
	Name  string // OpenSSL spelling
	Since string // SSLv3, TLSv1, TLSv1.2 or TLSv1.3
	Kx    string // any, ECDHE, DHE, RSA, ...
	Auth  string // any, ECDSA, RSA, ...
	Enc   string
	Bits  int
	Mac   string
}

// AEAD suites encrypt and authenticate in one step. The rest use CBC or stream modes.
func (s Suite) AEAD() bool { return s.Mac == "AEAD" }

// WorksAt reports whether the suite exists in a protocol version.
func (s Suite) WorksAt(version uint16) bool {
	switch s.Since {
	case "TLSv1.3":
		return version == TLS13
	case "TLSv1.2":
		return version == TLS12
	}
	return version < TLS13
}

const (
	TLS10 uint16 = 0x0301
	TLS11 uint16 = 0x0302
	TLS12 uint16 = 0x0303
	TLS13 uint16 = 0x0304

	Grease uint16 = 0x0a0a // stands for any RFC 8701 filler value
)

const (
	P256           uint16 = 23
	P384           uint16 = 24
	P521           uint16 = 25
	X25519         uint16 = 29
	X448           uint16 = 30
	MLKEM768       uint16 = 513
	MLKEM1024      uint16 = 514
	P256MLKEM768   uint16 = 4587
	X25519MLKEM768 uint16 = 4588
	P384MLKEM1024  uint16 = 4589
)

type pair struct {
	code uint16
	name string
}

// The first spelling is the one we print. Later ones are accepted when reading.
var groups = []pair{
	{X25519MLKEM768, "X25519MLKEM768"}, {P256MLKEM768, "SecP256r1MLKEM768"}, {P384MLKEM1024, "SecP384r1MLKEM1024"},
	{MLKEM768, "MLKEM768"}, {MLKEM1024, "MLKEM1024"},
	{X25519, "X25519"}, {P256, "P-256"}, {P384, "P-384"}, {P521, "P-521"}, {X448, "X448"},
	{256, "ffdhe2048"}, {257, "ffdhe3072"}, {258, "ffdhe4096"}, {259, "ffdhe6144"}, {260, "ffdhe8192"},
	{22, "secp256k1"}, {21, "secp224r1"}, {19, "secp192r1"}, {26, "brainpoolP256r1"}, {27, "brainpoolP384r1"}, {28, "brainpoolP512r1"},
	{P256, "prime256v1"}, {P256, "secp256r1"}, {P384, "secp384r1"}, {P521, "secp521r1"}, {19, "prime192v1"}, {512, "MLKEM512"},
	{25497, "X25519Kyber768Draft00"},
}

var sigs = []pair{
	{0x0403, "ecdsa_secp256r1_sha256"}, {0x0503, "ecdsa_secp384r1_sha384"}, {0x0603, "ecdsa_secp521r1_sha512"},
	{0x0804, "rsa_pss_rsae_sha256"}, {0x0805, "rsa_pss_rsae_sha384"}, {0x0806, "rsa_pss_rsae_sha512"},
	{0x0809, "rsa_pss_pss_sha256"}, {0x080a, "rsa_pss_pss_sha384"}, {0x080b, "rsa_pss_pss_sha512"},
	{0x0401, "rsa_pkcs1_sha256"}, {0x0501, "rsa_pkcs1_sha384"}, {0x0601, "rsa_pkcs1_sha512"},
	{0x0807, "ed25519"}, {0x0808, "ed448"}, {0x0904, "mldsa44"}, {0x0905, "mldsa65"}, {0x0906, "mldsa87"},
	{0x0203, "ecdsa_sha1"}, {0x0201, "rsa_pkcs1_sha1"}, {0x0303, "ecdsa_sha224"}, {0x0301, "rsa_pkcs1_sha224"},
	{0x081a, "ecdsa_brainpoolP256r1tls13_sha256"}, {0x081b, "ecdsa_brainpoolP384r1tls13_sha384"}, {0x081c, "ecdsa_brainpoolP512r1tls13_sha512"},
}

var (
	suiteByCode = map[uint16]Suite{}
	suiteByName = map[string]uint16{}
)

func init() {
	for _, s := range suites {
		suiteByCode[s.Code] = s
		suiteByName[strings.ToUpper(s.Name)] = s.Code
	}
}

// SuiteOf looks a suite up by number.
func SuiteOf(code uint16) (Suite, bool) { s, ok := suiteByCode[code]; return s, ok }

func SuiteName(code uint16) string {
	if s, ok := suiteByCode[code]; ok {
		return s.Name
	}
	return hex(code)
}

func hex(code uint16) string { return fmt.Sprintf("0x%04x", code) }

func nameOf(list []pair, code uint16) string {
	for _, p := range list {
		if p.code == code {
			return p.name
		}
	}
	return hex(code)
}

func codeOf(list []pair, name string) (uint16, bool) {
	for _, p := range list {
		if strings.EqualFold(p.name, name) {
			return p.code, true
		}
	}
	return fromHex(name)
}

func fromHex(s string) (uint16, bool) {
	if len(s) > 2 && strings.EqualFold(s[:2], "0x") {
		if v, err := strconv.ParseUint(s[2:], 16, 16); err == nil {
			return uint16(v), true
		}
	}
	return 0, false
}

func GroupName(code uint16) string { return nameOf(groups, code) }
func SigName(code uint16) string   { return nameOf(sigs, code) }

func Group(name string) (uint16, bool) { return codeOf(groups, name) }
func Sig(name string) (uint16, bool)   { return codeOf(sigs, name) }
func SuiteCode(name string) (uint16, bool) {
	if c, ok := suiteByName[strings.ToUpper(name)]; ok {
		return c, true
	}
	return fromHex(name)
}

func VersionName(v uint16) string {
	switch v {
	case TLS10:
		return "TLS 1.0"
	case TLS11:
		return "TLS 1.1"
	case TLS12:
		return "TLS 1.2"
	case TLS13:
		return "TLS 1.3"
	case 0x0300:
		return "SSL 3.0"
	}
	return hex(v)
}

// Version reads "TLSv1.2", "TLS 1.2" or "1.2".
func Version(s string) (uint16, bool) {
	s = strings.TrimLeft(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "TLS"), "V ")
	switch s {
	case "1", "1.0":
		return TLS10, true
	case "1.1":
		return TLS11, true
	case "1.2":
		return TLS12, true
	case "1.3":
		return TLS13, true
	}
	return 0, false
}

// PostQuantum reports whether a key exchange group resists a quantum computer.
func PostQuantum(g uint16) bool {
	return g == X25519MLKEM768 || g == P256MLKEM768 || g == P384MLKEM1024 || g == MLKEM768 || g == MLKEM1024
}

// IsGrease reports whether v is one of the RFC 8701 filler values.
func IsGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// CipherList is what an OpenSSL cipher string expands to.
type CipherList struct {
	Suites   []uint16 // TLS 1.2 and older, in order
	SecLevel int
	Ignored  []string // words OpenSSL would skip, or that we do not know
}

// DefaultSecLevel is what OpenSSL 3.2 and newer use when a config does not say.
const DefaultSecLevel = 2

// Ciphers expands an OpenSSL cipher string such as "HIGH:!aNULL:!MD5".
func Ciphers(text string) CipherList {
	out := CipherList{SecLevel: DefaultSecLevel}
	var active []uint16
	killed := map[uint16]bool{}
	for _, word := range strings.FieldsFunc(text, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == ';' }) {
		if v, ok := strings.CutPrefix(word, "@SECLEVEL="); ok {
			if n, err := strconv.Atoi(v); err == nil {
				out.SecLevel = n
			}
			continue
		}
		if word == "@STRENGTH" {
			slices.SortStableFunc(active, func(a, b uint16) int { return suiteByCode[b].Bits - suiteByCode[a].Bits })
			continue
		}
		op := byte(0)
		if strings.IndexByte("!-+", word[0]) >= 0 {
			op, word = word[0], word[1:]
		}
		match, known := selector(word)
		if !known {
			out.Ignored = append(out.Ignored, word)
			continue
		}
		switch op {
		case '!', '-':
			active = slices.DeleteFunc(active, func(c uint16) bool { return match(suiteByCode[c]) })
			if op == '!' {
				for _, s := range suites {
					if match(s) {
						killed[s.Code] = true
					}
				}
			}
		case '+':
			var keep, move []uint16
			for _, c := range active {
				if match(suiteByCode[c]) {
					move = append(move, c)
				} else {
					keep = append(keep, c)
				}
			}
			active = append(keep, move...)
		default:
			for _, s := range suites {
				if match(s) && s.Since != "TLSv1.3" && !killed[s.Code] && !slices.Contains(active, s.Code) {
					active = append(active, s.Code)
				}
			}
		}
	}
	out.Suites = active
	return out
}

func selector(word string) (func(Suite) bool, bool) {
	if c, ok := suiteByName[strings.ToUpper(word)]; ok {
		return func(s Suite) bool { return s.Code == c }, true
	}
	var parts []func(Suite) bool
	for _, w := range strings.Split(word, "+") {
		f, ok := keyword(w)
		if !ok {
			return nil, false
		}
		parts = append(parts, f)
	}
	return func(s Suite) bool {
		for _, f := range parts {
			if !f(s) {
				return false
			}
		}
		return true
	}, true
}

func outsideDefault(s Suite) bool {
	return s.Auth == "None" || s.Auth == "DSS" || strings.HasPrefix(s.Enc, "AESCCM") || strings.HasPrefix(s.Enc, "ARIA")
}

func keyword(w string) (func(Suite) bool, bool) {
	kx := func(names ...string) func(Suite) bool {
		return func(s Suite) bool { return slices.Contains(names, s.Kx) }
	}
	au := func(names ...string) func(Suite) bool {
		return func(s Suite) bool { return slices.Contains(names, s.Auth) }
	}
	enc := func(prefix string, bits int) func(Suite) bool {
		return func(s Suite) bool { return strings.HasPrefix(s.Enc, prefix) && (bits == 0 || s.Bits == bits) }
	}
	mac := func(m string) func(Suite) bool { return func(s Suite) bool { return s.Mac == m } }
	switch w {
	case "ALL":
		return func(s Suite) bool { return s.Enc != "None" }, true
	case "DEFAULT":
		return func(s Suite) bool { return s.Enc != "None" && !outsideDefault(s) }, true
	case "COMPLEMENTOFDEFAULT":
		return func(s Suite) bool { return s.Enc != "None" && outsideDefault(s) }, true
	case "HIGH":
		return func(s Suite) bool { return s.Bits >= 128 && s.Enc != "AESCCM8" }, true
	case "aNULL":
		return au("None"), true
	case "eNULL", "NULL":
		return func(s Suite) bool { return s.Enc == "None" }, true
	case "ECDHE", "EECDH", "kEECDH":
		return func(s Suite) bool { return s.Kx == "ECDHE" && s.Auth != "None" || s.Kx == "ECDHE" && w == "kEECDH" }, true
	case "kECDHE", "ECDH":
		return kx("ECDHE"), true
	case "DHE", "EDH":
		return func(s Suite) bool { return s.Kx == "DHE" && s.Auth != "None" }, true
	case "kDHE", "kEDH", "DH":
		return kx("DHE"), true
	case "kRSA":
		return kx("RSA"), true
	case "aRSA":
		return au("RSA"), true
	case "RSA":
		return kx("RSA"), true
	case "aECDSA", "ECDSA":
		return au("ECDSA"), true
	case "aDSS", "DSS":
		return au("DSS"), true
	case "AESGCM":
		return enc("AESGCM", 0), true
	case "AESCCM":
		return enc("AESCCM", 0), true
	case "AESCCM8":
		return enc("AESCCM8", 0), true
	case "AES":
		return enc("AES", 0), true
	case "AES128":
		return enc("AES", 128), true
	case "AES256":
		return enc("AES", 256), true
	case "CHACHA20":
		return enc("CHACHA20", 0), true
	case "CAMELLIA":
		return enc("Camellia", 0), true
	case "CAMELLIA128":
		return enc("Camellia", 128), true
	case "CAMELLIA256":
		return enc("Camellia", 256), true
	case "ARIA", "ARIAGCM":
		return enc("ARIA", 0), true
	case "SHA", "SHA1":
		return mac("SHA1"), true
	case "SHA256":
		return mac("SHA256"), true
	case "SHA384":
		return mac("SHA384"), true
	case "PSK", "kPSK":
		return func(s Suite) bool { return strings.Contains(s.Kx, "PSK") || w == "PSK" && s.Auth == "PSK" }, true
	case "SRP", "kSRP":
		return kx("SRP"), true
	case "TLSv1.2":
		return func(s Suite) bool { return s.Since == "TLSv1.2" }, true
	case "TLSv1.0", "TLSv1":
		return func(s Suite) bool { return s.Since == "TLSv1" }, true
	case "SSLv3":
		return func(s Suite) bool { return s.Since == "SSLv3" }, true
	}
	return nil, false
}
