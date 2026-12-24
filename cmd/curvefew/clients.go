package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AyushCoder9/curvefew/internal/capture"
	"github.com/AyushCoder9/curvefew/internal/clients"
	"github.com/AyushCoder9/curvefew/internal/hello"
	"github.com/AyushCoder9/curvefew/internal/intake"
	"github.com/AyushCoder9/curvefew/internal/names"
	"github.com/AyushCoder9/curvefew/internal/proof"
	"github.com/AyushCoder9/curvefew/internal/recording"
	"github.com/AyushCoder9/curvefew/internal/ssh"
)

/* ---------- secrets that stay on this machine ---------- */

func secret(name string, size int) ([]byte, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	dir = filepath.Join(dir, "curvefew")
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path)
	if err == nil && len(b) == size {
		return b, nil
	}
	if err == nil {
		return nil, fmt.Errorf("%s is damaged", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, size)
	rand.Read(b)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return b, os.WriteFile(path, b, 0o600)
}

func labelKey() ([]byte, error) { return secret("labels.key", 32) }

func signingKey() (*proof.Key, error) {
	b, err := secret("signing.key", 64)
	if err != nil {
		return nil, err
	}
	return proof.KeyFrom(b)
}

/* ---------- log-line and init ---------- */

func cmdLogLine(_ context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("say which server: curvefew log-line nginx, or haproxy")
	}
	switch args[0] {
	case "nginx":
		fmt.Println("# Paste this into the http block. Needs nginx 1.31.2 or newer.")
		fmt.Println("# It logs what programs can do. It does not log addresses or pages.")
		_, _ = io.WriteString(os.Stdout, intake.NGINXLine+"\n")
	case "haproxy":
		fmt.Println("# Paste this into the frontend that terminates TLS. Needs HAProxy 3.2 or newer, mode tcp.")
		_, _ = io.WriteString(os.Stdout, intake.HAProxyLine+"\n")
	default:
		return fmt.Errorf("there is no log line for %q", args[0])
	}
	fmt.Fprintln(os.Stderr, "\nThen run: curvefew record /var/log/nginx/curvefew.log -o clients.json")
	return nil
}

const starter = `# Curvefew rehearses these files whenever a pull request changes them.
configs:
  - path: nginx.conf
    server: nginx                  # or haproxy, envoy, caddy, ssh, aws
    image: nginx:1.31-alpine-slim   # the version you run

# Your own clients, from: curvefew record access.log -o clients.json
# Without this, the built-in programs are used.
# clients: clients.json

# Only needed when the certificate files are not in the repository.
certificates:
  # /etc/ssl/site.pem: p384

# Let one known problem through, with a reason and an end date.
exceptions: []
#  - client: Java 8
#    allow: locked-out
#    until: 2027-03-01
#    why: The warehouse scanner is replaced in February

# Days when "curvefew ring start" refuses to open a live window.
freeze: []
#  - 2026-12-24..2027-01-02
`

func cmdInit(_ context.Context, _ []string) error {
	f, err := os.OpenFile("curvefew.yml", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.WriteString(starter)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Println("Wrote curvefew.yml. Change the path in it to your own config.")
	return nil
}

/* ---------- record ---------- */

func openRecording(path string) (*recording.File, error) {
	rec, err := recording.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return recording.New(), nil
	}
	return rec, err
}

func cmdRecord(ctx context.Context, args []string) error {
	f := flags("record", "Read clients from nginx or HAProxy logs, or from Wireshark captures. Use - for standard input.")
	out := f.String("o", "clients.json", "the recording to add to")
	port := f.Uint("port", 0, "for captures: only connections to this port")
	send := f.Bool("send", false, "also send the counts to your dashboard (see connect)")
	files, err := parse(f, args)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("record needs at least one log or capture")
	}
	rec, err := openRecording(*out)
	if err != nil {
		return err
	}
	key, err := labelKey()
	if err != nil {
		return err
	}
	for _, name := range files {
		in := io.Reader(os.Stdin)
		if name != "-" {
			file, err := os.Open(name)
			if err != nil {
				return err
			}
			defer file.Close()
			in = file
		}
		b := bufio.NewReaderSize(in, 1<<16)
		head, _ := b.Peek(4)
		if isPcap(head) {
			var ports []uint16
			if *port > 0 {
				ports = []uint16{uint16(*port)}
			}
			n := 0
			packets, err := capture.File(b, capture.NewTracker(ports, func(s capture.Seen) {
				if n++; s.SSH != nil {
					rec.AddSSH(s.SSH, s.Finished, s.When)
					return
				}
				rec.Add(s.Shape, "", s.Finished, false, s.When)
			}))
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			fmt.Printf("%s: %s in %d packets\n", name, plural(n, "connection", "connections"), packets)
			continue
		}
		res, err := intake.Log(b, rec, key)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		fmt.Printf("%s: %d of %d lines used\n", name, res.Used, res.Lines)
		if res.Used == 0 {
			fmt.Println("  None of these lines has Curvefew's fields. Print the log setting with: curvefew log-line nginx")
		}
		if res.NoSignatures {
			fmt.Println("  This server is too old to log signature algorithms, so certificate problems may be missed.")
		}
	}
	if err := rec.Save(*out); err != nil {
		return err
	}
	list, skipped := rec.Report(nil, false)
	overSSH, more := rec.ReportSSH(false)
	skipped += more
	fmt.Printf("%s now has %s that connected", *out, plural(len(list), "kind of client", "kinds of client"))
	if len(overSSH) > 0 {
		fmt.Printf(", and %s", plural(len(overSSH), "kind of SSH client", "kinds of SSH client"))
	}
	fmt.Println(".")
	if *send {
		if err := sendClients(ctx, rec, *out); err != nil {
			return err
		}
	}
	if skipped > 0 {
		fmt.Printf("Another %d never finished a connection. Rehearsals leave them out.\n", skipped)
	}
	return nil
}

func isPcap(h []byte) bool {
	switch string(h) {
	case "\xd4\xc3\xb2\xa1", "\xa1\xb2\xc3\xd4", "\x4d\x3c\xb2\xa1", "\xa1\xb2\x3c\x4d", "\x0a\x0d\x0d\x0a":
		return true
	}
	return false
}

/* ---------- listen and run ---------- */

func describe(s *hello.Shape) string {
	var b strings.Builder
	name := "Not in the built-in list"
	id := s.ID()
	for _, c := range clients.Lab() {
		if c.ID == id {
			name = "Looks like " + c.Name
			break
		}
	}
	fmt.Fprintf(&b, "%s\n", bold(name))
	row := func(label string, list []uint16, show func(uint16) string, most int) {
		var out []string
		for _, v := range list {
			if v != names.Grease && v != 0x00ff {
				out = append(out, show(v))
			}
		}
		more := ""
		if len(out) > most {
			more = fmt.Sprintf(" and %d more", len(out)-most)
			out = out[:most]
		}
		fmt.Fprintf(&b, "  %-13s %s%s\n", label, strings.Join(out, ", "), more)
	}
	g, _ := s.Groups()
	sg, _ := s.Signatures()
	row("Versions", s.Versions(), names.VersionName, 5)
	row("Key exchange", g, names.GroupName, 6)
	row("Signatures", sg, names.SigName, 6)
	row("Ciphers", s.Ciphers, names.SuiteName, 5)
	return b.String()
}

// first reads one ClientHello from a connection and returns the raw bytes too.
func first(c net.Conn) (*hello.Shape, []byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(8 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	var got []byte
	buf := make([]byte, 4096)
	for len(got) < hello.MaxHello {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		need, bad := hello.Need(got)
		if bad != nil {
			return nil, got, bad
		}
		if need > 0 && len(got) >= need {
			s, err := hello.Parse(got[:need])
			return s, got, err
		}
		if err != nil {
			return nil, got, err
		}
	}
	return nil, got, hello.ErrTooLong
}

// firstSSH answers with a version line, because SSH clients wait for one before they say what they can do.
func firstSSH(c net.Conn, got []byte) (*ssh.Shape, error) {
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(c, "SSH-2.0-curvefew\r\n"); err != nil {
		return nil, err
	}
	var r ssh.Reader
	buf := make([]byte, 4096)
	for {
		if err := r.Write(got); r.Shape != nil || err != nil {
			return r.Shape, err
		}
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		got = buf[:n]
	}
}

func describeSSH(s *ssh.Shape) string {
	b := bold(s.Name()) + "\n"
	for _, l := range []struct {
		label string
		list  []string
	}{{"Key exchange", s.Kex}, {"Host keys", s.HostKeys}, {"Ciphers", s.Ciphers}, {"MACs", s.MACs}} {
		b += fmt.Sprintf("  %-13s %s\n", l.label, strings.Join(l.list, ", "))
	}
	return b
}

func cmdListen(ctx context.Context, args []string) error {
	f := flags("listen", "Wait for programs to connect and show what each one offers. The connection is then closed.")
	addr := f.String("on", "127.0.0.1:8443", "address to listen on")
	out := f.String("o", "", "also add them to this recording")
	if _, err := parse(f, args); err != nil {
		return err
	}
	rec := recording.New()
	if *out != "" {
		var err error
		if rec, err = openRecording(*out); err != nil {
			return err
		}
	}
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *addr)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	fmt.Printf("Listening on %s. Try: curl https://%s\nSSH clients work too. Press Ctrl+C to stop.\n\n", *addr, *addr)
	var mu sync.Mutex
	slots := make(chan struct{}, 64)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		slots <- struct{}{}
		go func() {
			defer func() { c.Close(); <-slots }()
			s, raw, err := first(c)
			var over *ssh.Shape
			if err != nil && strings.HasPrefix(string(raw), "SSH-") {
				over, err = firstSSH(c, raw)
			}
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if over != nil {
				fmt.Println(describeSSH(over))
				rec.AddSSH(over, true, time.Now())
			} else {
				fmt.Println(describe(s))
				rec.Add(s, "", true, false, time.Now())
			}
			if *out != "" {
				if err := rec.Save(*out); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
			}
		}()
	}
}

// cmdRun starts a program with a local proxy that passes everything through and reads only the first message.
func cmdRun(ctx context.Context, args []string) error {
	f := flags("run", "Run a program and record what it offers to the servers it calls. Usage: curvefew run -- npm test")
	out := f.String("o", "outgoing.json", "the recording to add to")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() == 0 {
		return errors.New("say what to run: curvefew run -- <command>")
	}
	rec, err := openRecording(*out)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	var mu sync.Mutex
	seen := 0
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "curvefew passes only HTTPS through", http.StatusNotImplemented)
			return
		}
		up, err := net.DialTimeout("tcp", r.Host, 15*time.Second)
		if err != nil {
			http.Error(w, "cannot reach the server", http.StatusBadGateway)
			return
		}
		defer up.Close()
		down, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer down.Close()
		_, _ = io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
		s, raw, err := first(down)
		if err == nil {
			mu.Lock()
			rec.Add(s, "", true, false, time.Now())
			seen++
			mu.Unlock()
		}
		if _, err := up.Write(raw); err != nil {
			return
		}
		go func() { _, _ = io.Copy(up, down); up.Close() }()
		_, _ = io.Copy(down, up)
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	proxy := "http://" + l.Addr().String()
	cmd := exec.CommandContext(ctx, f.Arg(0), f.Args()[1:]...)
	cmd.Env = append(os.Environ(), "HTTPS_PROXY="+proxy, "https_proxy="+proxy, "NODE_USE_ENV_PROXY=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	runErr := cmd.Run()
	mu.Lock()
	defer mu.Unlock()
	if seen == 0 {
		fmt.Fprintln(os.Stderr, "\ncurvefew: no HTTPS connection came through. Some programs ignore HTTPS_PROXY. Point those at: curvefew listen")
		return runErr
	}
	if err := rec.Save(*out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\ncurvefew: %s, %s in %s\n", plural(seen, "connection", "connections"), plural(len(rec.Clients), "kind of client", "kinds of client"), *out)
	return runErr
}
