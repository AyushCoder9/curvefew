// Package cbom writes a CycloneDX 1.7 list of the cryptography a server offers, and, unlike most such
// lists, what its clients really receive.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

type m = map[string]any

func prop(name, value string) m { return m{"name": "curvefew:" + name, "value": value} }

func algorithm(ref, name, primitive string, level int, props ...m) m {
	c := m{"type": "cryptographic-asset", "bom-ref": ref, "name": name,
		"cryptoProperties": m{"assetType": "algorithm", "algorithmProperties": m{"primitive": primitive, "nistQuantumSecurityLevel": level}}}
	if len(props) > 0 {
		c["properties"] = props
	}
	return c
}

// Write returns the document.
func Write(sites []nginx.Site, clients []report.Client, version string) ([]byte, error) {
	var parts []m
	for i, s := range sites {
		received := map[uint16]int{}
		in := 0
		for _, c := range clients {
			if o := rules.Predict(c.Shape, &s.Settings); o.OK {
				in++
				received[o.Group]++
			}
		}
		var suites []m
		refs := []string{}
		for _, g := range s.Settings.Groups {
			ref := fmt.Sprintf("site%d/kx/%s", i, names.GroupName(g))
			refs = append(refs, ref)
			level, primitive := 0, "key-agree"
			switch g {
			case names.X25519MLKEM768, names.P256MLKEM768, names.MLKEM768:
				level, primitive = 3, "kem"
			case names.P384MLKEM1024, names.MLKEM1024:
				level, primitive = 5, "kem"
			}
			parts = append(parts, algorithm(ref, names.GroupName(g), primitive, level, prop("clients-that-receive-it", fmt.Sprint(received[g])), prop("clients-tested", fmt.Sprint(len(clients)))))
		}
		for _, c := range append(slices.Clone(s.Settings.Ciphers13), s.Settings.Ciphers...) {
			if x, ok := names.SuiteOf(c); ok {
				suites = append(suites, m{"name": x.Name, "identifiers": []string{fmt.Sprintf("0x%02X", c>>8), fmt.Sprintf("0x%02X", c&0xff)}})
			}
		}
		for _, k := range s.Settings.Certs {
			level := 0
			if k == rules.CertMLDSA65 {
				level = 3
			}
			ref := fmt.Sprintf("site%d/cert/%s", i, k)
			refs = append(refs, ref)
			parts = append(parts, algorithm(ref, verdict.CertName(k), "signature", level))
		}
		for _, v := range s.Settings.Usable() {
			own := []m{}
			for _, x := range suites {
				if code, _ := names.SuiteCode(x["name"].(string)); func() bool { y, _ := names.SuiteOf(code); return y.WorksAt(v) }() {
					own = append(own, x)
				}
			}
			parts = append(parts, m{"type": "cryptographic-asset", "bom-ref": fmt.Sprintf("site%d/%s", i, strings.ReplaceAll(names.VersionName(v), " ", "")), "name": s.Name + " " + names.VersionName(v),
				"cryptoProperties": m{"assetType": "protocol", "protocolProperties": m{"type": "tls", "version": strings.TrimPrefix(names.VersionName(v), "TLS "), "cipherSuites": own, "cryptoRefArray": refs}},
				"properties":       []m{prop("clients-that-connect", fmt.Sprint(in)), prop("clients-tested", fmt.Sprint(len(clients)))}})
		}
	}
	return document(parts, version)
}

// WriteSSH returns the same for an SSH server.
func WriteSSH(s *ssh.Settings, clients []*ssh.Shape, version string) ([]byte, error) {
	in, received := 0, map[string]int{}
	for _, c := range clients {
		if o := ssh.Predict(c, s); o.OK {
			in++
			for _, a := range []string{o.Kex, o.HostKey, o.Enc, o.MAC} {
				received[a]++
			}
		}
	}
	var parts []m
	var refs []string
	for _, l := range []struct {
		kind, primitive string
		list            []string
	}{{"kex", "key-agree", s.Kex}, {"hostkey", "signature", s.HostKeys}, {"cipher", "ae", s.Ciphers}, {"mac", "mac", s.MACs}} {
		for _, a := range l.list {
			ref, level, primitive := "ssh/"+l.kind+"/"+a, 0, l.primitive
			switch {
			case strings.HasPrefix(a, "mlkem1024"):
				level, primitive = 5, "kem"
			case strings.HasPrefix(a, "mlkem768"):
				level, primitive = 3, "kem"
			case ssh.PostQuantum(a): // NIST has not rated NTRU Prime
				primitive = "kem"
			}
			refs = append(refs, ref)
			parts = append(parts, algorithm(ref, a, primitive, level, prop("clients-that-receive-it", fmt.Sprint(received[a])), prop("clients-tested", fmt.Sprint(len(clients)))))
		}
	}
	parts = append(parts, m{"type": "cryptographic-asset", "bom-ref": "ssh/protocol", "name": "SSH on port " + s.Port,
		"cryptoProperties": m{"assetType": "protocol", "protocolProperties": m{"type": "ssh", "version": "2.0", "cryptoRefArray": refs}},
		"properties":       []m{prop("clients-that-connect", fmt.Sprint(in)), prop("clients-tested", fmt.Sprint(len(clients)))}})
	return document(parts, version)
}

func document(parts []m, version string) ([]byte, error) {
	id := make([]byte, 16)
	rand.Read(id)
	id[6], id[8] = id[6]&15|64, id[8]&63|128
	doc := m{"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
		"serialNumber": fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:]),
		"metadata":     m{"timestamp": time.Now().UTC().Format(time.RFC3339), "tools": m{"components": []m{{"type": "application", "name": "curvefew", "version": version}}}},
		"components":   parts}
	return json.MarshalIndent(doc, "", "  ")
}
