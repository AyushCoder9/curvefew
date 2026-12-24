// Package envoy reads the TLS settings of Envoy listeners.
package envoy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

type params struct {
	Min     string   `yaml:"tls_minimum_protocol_version"`
	Max     string   `yaml:"tls_maximum_protocol_version"`
	Ciphers []string `yaml:"cipher_suites"`
	Curves  []string `yaml:"ecdh_curves"`
}

type listener struct {
	Name    string `yaml:"name"`
	Address struct {
		Socket struct {
			Port int `yaml:"port_value"`
		} `yaml:"socket_address"`
	} `yaml:"address"`
	Chains []chain `yaml:"filter_chains"`
}

type chain struct {
	Match struct {
		Names []string `yaml:"server_names"`
	} `yaml:"filter_chain_match"`
	Socket struct {
		Config struct {
			Prefer bool `yaml:"prefer_client_ciphers"`
			Common struct {
				Params params `yaml:"tls_params"`
				Certs  []struct {
					Chain struct {
						File string `yaml:"filename"`
					} `yaml:"certificate_chain"`
				} `yaml:"tls_certificates"`
			} `yaml:"common_tls_context"`
		} `yaml:"typed_config"`
	} `yaml:"transport_socket"`
}

// Envoy 1.40's own lists for listeners, in builds that are not FIPS.
var (
	defaultCiphers = []uint16{0xC02B, 0xCCA9, 0xC02F, 0xCCA8, 0xC02C, 0xC030}
	defaultGroups  = []uint16{names.X25519, names.P256}
)

// Parse returns one site per filter chain that terminates TLS.
func Parse(text string, kind nginx.CertKind) ([]nginx.Site, error) {
	if len(text) > nginx.MaxFile {
		return nil, fmt.Errorf("the file is too large")
	}
	var root struct {
		Static struct {
			Listeners []yaml.Node `yaml:"listeners"`
		} `yaml:"static_resources"`
	}
	if err := yaml.Unmarshal([]byte(text), &root); err != nil {
		return nil, fmt.Errorf("this is not valid YAML or JSON: %w", err)
	}
	var sites []nginx.Site
	for _, n := range root.Static.Listeners {
		var l listener
		if err := n.Decode(&l); err != nil {
			return nil, err
		}
		for i, c := range l.Chains {
			tls := c.Socket.Config.Common
			if len(tls.Certs) == 0 {
				continue
			}
			s := nginx.Site{Name: l.Name, Listen: []string{fmt.Sprint(l.Address.Socket.Port)}, Default: i == 0, Line: n.Line}
			if len(c.Match.Names) > 0 {
				s.Name = c.Match.Names[0]
			}
			if err := fill(&s, c, kind); err != nil {
				return nil, fmt.Errorf("listener %s: %w", l.Name, err)
			}
			sites = append(sites, s)
		}
	}
	return sites, nil
}

func version(text string, fallback uint16) (uint16, error) {
	switch text {
	case "", "TLS_AUTO":
		return fallback, nil
	}
	v, ok := names.Version(strings.ReplaceAll(text, "_", "."))
	if !ok {
		return 0, fmt.Errorf("unknown version %q", text)
	}
	return v, nil
}

func fill(s *nginx.Site, c chain, kind nginx.CertKind) error {
	t, p := &s.Settings, c.Socket.Config.Common.Params
	t.Family, t.ServerOrder = rules.Envoy, !c.Socket.Config.Prefer
	lo, err := version(p.Min, names.TLS12)
	if err != nil {
		return err
	}
	hi, err := version(p.Max, names.TLS13)
	if err != nil {
		return err
	}
	for v := lo; v <= hi; v++ {
		t.Versions = append(t.Versions, v)
	}
	if len(t.Versions) == 0 {
		return fmt.Errorf("the lowest version is above the highest")
	}
	t.Ciphers13 = []uint16{0x1301, 0x1302, 0x1303}
	t.Ciphers = slices.Clone(defaultCiphers)
	if len(p.Ciphers) > 0 {
		t.Ciphers = nil
		for _, group := range p.Ciphers {
			for _, n := range strings.Split(strings.Trim(group, "[]"), "|") { // [A|B] means equal preference
				code, ok := names.SuiteCode(n)
				if !ok {
					return fmt.Errorf("unknown cipher %q", n)
				}
				t.Ciphers = append(t.Ciphers, code)
			}
		}
	}
	t.Groups = slices.Clone(defaultGroups)
	if len(p.Curves) > 0 {
		t.Groups = nil
		for _, n := range p.Curves {
			g, ok := names.Group(n)
			if !ok {
				return fmt.Errorf("unknown curve %q", n)
			}
			t.Groups = append(t.Groups, g)
		}
	}
	for _, x := range c.Socket.Config.Common.Certs {
		s.CertPath = append(s.CertPath, x.Chain.File)
		k, err := kind(x.Chain.File)
		if err != nil {
			return err
		}
		if k == rules.CertMLDSA65 {
			return fmt.Errorf("Envoy 1.40 cannot serve an ML-DSA certificate")
		}
		t.Certs = append(t.Certs, k)
	}
	return nil
}

type m = map[string]any

// Render writes a config with only the encryption settings of the sites.
func Render(sites []nginx.Site, first int) (string, map[string]int) {
	port := map[string]int{}
	var ls []any
	for i, s := range sites {
		p := first + i
		port[fmt.Sprint(i)] = p
		t := s.Settings
		var cs, gs []string
		for _, c := range t.Ciphers {
			cs = append(cs, names.SuiteName(c))
		}
		for _, g := range t.Groups {
			gs = append(gs, names.GroupName(g))
		}
		var pairs []any
		for _, c := range t.Certs {
			pairs = append(pairs, m{"certificate_chain": m{"filename": "/box/" + c + ".pem"}, "private_key": m{"filename": "/box/" + c + ".key"}})
		}
		v := func(x uint16) string {
			return "TLSv" + strings.ReplaceAll(strings.TrimPrefix(names.VersionName(x), "TLS "), ".", "_")
		}
		tls := m{"@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext", "disable_stateless_session_resumption": true, "prefer_client_ciphers": !t.ServerOrder,
			"common_tls_context": m{"tls_certificates": pairs, "tls_params": m{"tls_minimum_protocol_version": v(t.Versions[0]), "tls_maximum_protocol_version": v(t.Versions[len(t.Versions)-1]), "cipher_suites": cs, "ecdh_curves": gs}}}
		hcm := m{"@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager", "stat_prefix": "x",
			"route_config": m{"virtual_hosts": []any{m{"name": "a", "domains": []string{"*"}, "routes": []any{m{"match": m{"prefix": "/"}, "direct_response": m{"status": 200}}}}}},
			"http_filters": []any{m{"name": "envoy.filters.http.router", "typed_config": m{"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}}}}
		ls = append(ls, m{"name": fmt.Sprint("l", i), "address": m{"socket_address": m{"address": "0.0.0.0", "port_value": p}},
			"filter_chains": []any{m{"transport_socket": m{"name": "envoy.transport_sockets.tls", "typed_config": tls}, "filters": []any{m{"name": "envoy.filters.network.http_connection_manager", "typed_config": hcm}}}}})
	}
	b, _ := json.Marshal(m{"static_resources": m{"listeners": ls}})
	return string(b), port
}
