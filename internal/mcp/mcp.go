// Package mcp offers Curvefew to AI coding agents over the Model Context Protocol, on standard input
// and output. The tools only read what they are given. They cannot change files or settings.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/rehearse"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/ssh"
	"github.com/AyushCoder9/curvefew/internal/verdict"
)

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type fault struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
	run         func(ctx context.Context, in args) (string, error)
}

type args struct {
	Old     string `json:"old_config"`
	New     string `json:"new_config"`
	Config  string `json:"config"`
	Server  string `json:"server"`
	Real    bool   `json:"ask_real_server"`
	Client  string `json:"client"`
	Allowed int    `json:"can_lose"`
}

var versions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const maxLine = 4 << 20

// Serve answers requests until the input ends.
func Serve(ctx context.Context, in io.Reader, out io.Writer, version string, clients []report.Client, overSSH []report.SSHClient) error {
	text := func(about string) map[string]any { return map[string]any{"type": "string", "description": about} }
	server := map[string]any{"type": "string", "enum": rehearse.Families, "description": "Which server the config is for. Leave out to guess."}
	schema := func(need []string, props map[string]any) map[string]any {
		return map[string]any{"type": "object", "properties": props, "required": need, "additionalProperties": false}
	}
	safe := map[string]any{"readOnlyHint": true, "openWorldHint": false}
	options := func(a args) rehearse.Options {
		o := rehearse.Options{Family: a.Server, RulesOnly: !a.Real, Clients: clients, SSH: overSSH, Dir: "."}
		if o.Family == "" {
			o.Family = rehearse.Guess("", a.New+a.Config)
		}
		return o
	}
	tools := []tool{
		{Name: "rehearse_change", Title: "Rehearse an encryption change", Annotations: safe,
			Description: "Call this before you change TLS or SSH settings such as protocols, ciphers, curves, certificates or KexAlgorithms. It compares the old and new config and lists which real clients would be locked out, and which would still connect but silently lose protection. A change that weakens clients raises no error anywhere else.",
			InputSchema: schema([]string{"old_config", "new_config"}, map[string]any{"old_config": text("The whole config file as it is now."), "new_config": text("The whole config file with your change."), "server": server,
				"ask_real_server": map[string]any{"type": "boolean", "description": "Also start the real server in a locked container. Slower, needs Docker."}}),
			run: func(ctx context.Context, a args) (string, error) {
				rs, err := rehearse.Run(ctx, a.Old, a.New, options(a))
				if err != nil {
					return "", err
				}
				return report.Markdown(rs), nil
			}},
		{Name: "strictest_settings", Title: "Find the strictest safe settings", Annotations: safe,
			Description: "Finds the tightest TLS versions, key exchange methods and ciphers that lock out, weaken and slow down none of the known clients.",
			InputSchema: schema([]string{"config"}, map[string]any{"config": text("The whole config file."), "server": server, "can_lose": map[string]any{"type": "integer", "minimum": 0, "description": "How many clients may be locked out. Normally 0."}}),
			run: func(_ context.Context, a args) (string, error) {
				if o := options(a); o.Family == rules.SSH {
					s, err := ssh.Read(a.Config, "", nil)
					if err != nil {
						return "", err
					}
					var shapes []*ssh.Shape
					for _, c := range overSSH {
						shapes = append(shapes, c.Shape)
					}
					got, lost := ssh.Strictest(shapes, *s, max(0, a.Allowed))
					return fmt.Sprintf("Losing %d of %d clients:\n- KexAlgorithms %s\n- HostKeyAlgorithms %s\n- Ciphers %s\n- MACs %s\n", lost, len(shapes),
						strings.Join(got.Kex, ","), strings.Join(got.HostKeys, ","), strings.Join(got.Ciphers, ","), strings.Join(got.MACs, ",")), nil
				}
				sites, err := options(a).Parse(a.Config)
				if err != nil {
					return "", err
				}
				var shapes []*hello.Shape
				for _, c := range clients {
					shapes = append(shapes, c.Shape)
				}
				var b strings.Builder
				for _, s := range sites {
					got := verdict.Strictest(shapes, s.Settings, max(0, a.Allowed))
					fmt.Fprintf(&b, "%s, losing %d of %d clients:\n", report.Clean(s.Name), got.Lost, len(shapes))
					b.WriteString("- versions: " + join(got.Settings.Versions, names.VersionName) + "\n- key exchange: " + join(got.Settings.Groups, names.GroupName) + "\n- ciphers for TLS 1.2 and older: " + join(got.Settings.Ciphers, names.SuiteName) + "\n")
				}
				return b.String(), nil
			}},
		{Name: "list_clients", Title: "List known clients", Annotations: safe,
			Description: "Lists the clients Curvefew knows for this server, with the newest TLS version and whether each supports post-quantum key exchange.",
			InputSchema: schema(nil, map[string]any{"client": text("Only names containing this word.")}),
			run: func(_ context.Context, a args) (string, error) {
				var b strings.Builder
				for _, c := range clients {
					name := report.Clean(c.Name)
					if !strings.Contains(strings.ToLower(name), strings.ToLower(a.Client)) {
						continue
					}
					g, _ := c.Shape.Groups()
					pq := "no post-quantum"
					if slices.ContainsFunc(g, names.PostQuantum) {
						pq = "post-quantum"
					}
					top := "unknown version"
					if v := c.Shape.Versions(); len(v) > 0 {
						top = names.VersionName(v[0])
					}
					fmt.Fprintf(&b, "- %s: %s, %s\n", name, top, pq)
				}
				if b.Len() == 0 {
					return "No client matches.", nil
				}
				return b.String(), nil
			}},
	}

	w := json.NewEncoder(out)
	w.SetEscapeHTML(false)
	reply := func(id json.RawMessage, result any, f *fault) error {
		m := map[string]any{"jsonrpc": "2.0", "id": id}
		if f != nil {
			m["error"] = f
		} else {
			m["result"] = result
		}
		return w.Encode(m)
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() && ctx.Err() == nil {
		if len(strings.TrimSpace(sc.Text())) == 0 {
			continue
		}
		var q request
		if err := json.Unmarshal(sc.Bytes(), &q); err != nil {
			if err := reply(json.RawMessage("null"), nil, &fault{-32700, "not JSON"}); err != nil {
				return err
			}
			continue
		}
		if len(q.ID) == 0 { // a notification needs no answer
			continue
		}
		var err error
		switch q.Method {
		case "initialize":
			var p struct {
				Version string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(q.Params, &p)
			if !slices.Contains(versions, p.Version) {
				p.Version = versions[0]
			}
			err = reply(q.ID, map[string]any{"protocolVersion": p.Version, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "curvefew", "version": version},
				"instructions": "Before changing TLS or SSH settings in nginx, HAProxy, Envoy, Caddy or sshd_config, call rehearse_change with the old and new file. Do not apply a change that locks clients out or weakens them without asking the person first."}, nil)
		case "ping":
			err = reply(q.ID, map[string]any{}, nil)
		case "tools/list":
			err = reply(q.ID, map[string]any{"tools": tools}, nil)
		case "tools/call":
			var p struct {
				Name string          `json:"name"`
				Args json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(q.Params, &p)
			i := slices.IndexFunc(tools, func(t tool) bool { return t.Name == p.Name })
			if i < 0 {
				err = reply(q.ID, nil, &fault{-32602, "there is no such tool"})
				break
			}
			var a args
			text, bad := "", error(nil)
			if len(p.Args) > 0 {
				bad = json.Unmarshal(p.Args, &a)
			}
			if bad == nil {
				text, bad = tools[i].run(ctx, a)
			}
			if bad != nil {
				text = "This did not work: " + bad.Error()
			}
			err = reply(q.ID, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": bad != nil}, nil)
		default:
			err = reply(q.ID, nil, &fault{-32601, "unknown method"})
		}
		if err != nil {
			return err
		}
	}
	return sc.Err()
}

func join(list []uint16, name func(uint16) string) string {
	var out []string
	for _, v := range list {
		out = append(out, name(v))
	}
	return strings.Join(out, ", ")
}
