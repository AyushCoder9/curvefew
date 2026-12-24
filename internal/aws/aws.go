// Package aws finds the security policies of AWS load balancers in Terraform, CloudFormation or CDK files.
// AWS runs these servers, so they can only be predicted from the published list and never rehearsed.
package aws

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/nginx"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

// The published ciphers, in AWS's order:
// https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
const (
	restricted = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
	forward    = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384"
	ext1       = forward + ":AES128-GCM-SHA256:AES128-SHA256:AES256-GCM-SHA384:AES256-SHA256"
	ext2       = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES128-SHA256:AES128-SHA:AES256-GCM-SHA384:AES256-SHA256:AES256-SHA"
)

type policy struct {
	low, high uint16
	ciphers   string
	quantum   bool
}

var policies = map[string]policy{
	"TLS13-1-3-2021-06":         {names.TLS13, names.TLS13, "", false},
	"TLS13-1-3-PQ-2025-09":      {names.TLS13, names.TLS13, "", true},
	"TLS13-1-2-2021-06":         {names.TLS12, names.TLS13, forward, false},
	"TLS13-1-2-PQ-2025-09":      {names.TLS12, names.TLS13, forward, true},
	"TLS13-1-2-Res-2021-06":     {names.TLS12, names.TLS13, restricted, false},
	"TLS13-1-2-Res-PQ-2025-09":  {names.TLS12, names.TLS13, restricted, true},
	"TLS13-1-2-Ext1-2021-06":    {names.TLS12, names.TLS13, ext1, false},
	"TLS13-1-2-Ext1-PQ-2025-09": {names.TLS12, names.TLS13, ext1, true},
	"TLS13-1-2-Ext2-2021-06":    {names.TLS12, names.TLS13, ext2, false},
	"TLS13-1-2-Ext2-PQ-2025-09": {names.TLS12, names.TLS13, ext2, true},
	"TLS13-1-1-2021-06":         {names.TLS11, names.TLS13, ext2, false},
	"TLS13-1-0-2021-06":         {names.TLS10, names.TLS13, ext2, false},
	"TLS13-1-0-PQ-2025-09":      {names.TLS10, names.TLS13, ext2, true},
	"TLS-1-2-Ext-2018-06":       {names.TLS12, names.TLS12, ext2, false},
	"TLS-1-2-2017-01":           {names.TLS12, names.TLS12, ext1, false},
	"TLS-1-1-2017-01":           {names.TLS11, names.TLS12, ext2, false},
	"2016-08":                   {names.TLS10, names.TLS12, ext2, false},
}

// Name finds a policy in a file.
var Name = regexp.MustCompile(`ELBSecurityPolicy-([A-Za-z0-9-]+)`)

// Parse returns one site for each policy named in the file. The certificate is not in such files, so its
// type comes from "--cert aws=p256", and is RSA 2048 when nobody says.
func Parse(text string, kind nginx.CertKind) ([]nginx.Site, error) {
	if len(text) > nginx.MaxFile {
		return nil, fmt.Errorf("the file is too large")
	}
	cert, err := kind("aws")
	said := err == nil
	if !said {
		cert = rules.CertRSA2048
	}
	var sites []nginx.Site
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "#") || strings.HasPrefix(l, "//") {
			continue
		}
		for _, m := range Name.FindAllStringSubmatch(l, 8) {
			p, ok := policies[m[1]]
			if !ok {
				return nil, fmt.Errorf("line %d: Curvefew does not know the policy %s yet", i+1, m[0])
			}
			s := nginx.Site{Name: fmt.Sprintf("load balancer %d", len(sites)+1), Listen: []string{"443"}, Default: true, Line: i + 1}
			t := &s.Settings
			t.Family, t.ServerOrder, t.Certs, t.Ciphers13 = rules.AWS, true, []string{cert}, []uint16{0x1301, 0x1302, 0x1303}
			for v := p.low; v <= p.high; v++ {
				t.Versions = append(t.Versions, v)
			}
			t.Ciphers = slices.Clone(names.Ciphers(p.ciphers).Suites)
			if p.quantum {
				t.Groups = []uint16{names.X25519MLKEM768, names.P256MLKEM768, names.P384MLKEM1024}
			}
			t.Groups = append(t.Groups, names.X25519, names.P256, names.P384)
			s.Notes = append(s.Notes, nginx.Note{Line: i + 1, Text: m[0] + " is predicted from AWS's published list. AWS runs the server, so Curvefew can't ask a real one. The ordinary key exchange methods are assumed to be X25519, P-256 and P-384."})
			if !said {
				s.Notes = append(s.Notes, nginx.Note{Line: i + 1, Text: "This file doesn't say which certificate is used, so RSA 2048 is assumed. Set it with --cert aws=p256."})
			}
			sites = append(sites, s)
		}
	}
	return sites, nil
}
