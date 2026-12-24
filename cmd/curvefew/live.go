package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/capture"
	"github.com/AyushCoder9/curvefew/internal/mcp"
	"github.com/AyushCoder9/curvefew/internal/project"
	"github.com/AyushCoder9/curvefew/internal/recording"
	"github.com/AyushCoder9/curvefew/internal/rehearse"
	"github.com/AyushCoder9/curvefew/internal/report"
	"github.com/AyushCoder9/curvefew/internal/ring"
	"github.com/AyushCoder9/curvefew/internal/rules"
	"github.com/AyushCoder9/curvefew/internal/site"
	"github.com/AyushCoder9/curvefew/internal/watch"
)

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

/* ---------- watch ---------- */

func cmdWatch(ctx context.Context, args []string) error {
	f := flags("watch", "Note each kind of client as it connects. Reads the start of connections and decrypts nothing. Linux only.")
	list := f.String("ports", "443", "ports to watch, separated by commas. Add 22 for SSH")
	iface := f.String("interface", "", "network interface (default: all)")
	out := f.String("o", "clients.json", "the recording to add to")
	send := f.Bool("send", false, "also send the counts to your dashboard every minute (see connect)")
	length := f.Duration("for", 0, "stop after this long, such as 24h (default: until stopped)")
	if _, err := parse(f, args); err != nil {
		return err
	}
	var ports []uint16
	for _, p := range strings.Split(*list, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 16)
		if err != nil || n == 0 {
			return fmt.Errorf("%q is not a port", p)
		}
		ports = append(ports, uint16(n))
	}
	var link *site.Link
	if *send { // read the key before giving up permissions
		var err error
		if link, err = openLink(); err != nil {
			return err
		}
	}
	s, err := watch.Open(*iface, ports)
	if err != nil {
		return err
	}
	defer s.Close()
	uid, gid := os.Getuid(), os.Getgid()
	if uid == 0 { // go back to whoever ran sudo, or to nobody
		uid, gid = 65534, 65534
		if u, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil && u > 0 {
			if g, err := strconv.Atoi(os.Getenv("SUDO_GID")); err == nil && g > 0 {
				uid, gid = u, g
			}
		}
	}
	if err := watch.Drop(uid, gid); err != nil {
		return err
	}
	rec, err := openRecording(*out)
	if err != nil {
		return err
	}
	if err := rec.Save(*out); err != nil { // find out now, not after a day of watching
		return fmt.Errorf("cannot write %s as user %d: %w", *out, uid, err)
	}
	if *length > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, *length)
		defer stop()
	}
	seen, dirty := 0, false
	t := capture.NewTracker(ports, func(c capture.Seen) {
		seen, dirty = seen+1, true
		before := len(rec.Clients)
		if c.SSH != nil {
			if rec.AddSSH(c.SSH, c.Finished, c.When); len(rec.Clients) > before && before < 200 {
				fmt.Printf("%s  new client %s  %s\n", c.When.Format(time.TimeOnly), c.SSH.ID()[:6], bold(c.SSH.Name()))
			}
			return
		}
		rec.Add(c.Shape, "", c.Finished, false, c.When)
		if len(rec.Clients) > before && before < 200 {
			first, _, _ := strings.Cut(describe(c.Shape), "\n")
			fmt.Printf("%s  new client %s  %s\n", c.When.Format(time.TimeOnly), c.Shape.ID()[:6], first)
		}
	})
	fmt.Printf("Watching port %s. Special permissions given up. Press Ctrl+C to stop.\n", *list)
	saved, sent, missed := time.Now(), time.Now(), 0
	busy := make(chan func(), 1) // a finished upload, to be applied here because rec has one owner
	uploading := false
	upload := func(ctx context.Context) {
		batch, done := nextBatch(rec, link.ID)
		if batch == nil {
			return
		}
		if err := rec.Save(*out); err != nil {
			fmt.Fprintln(os.Stderr, "curvefew:", err)
			return
		}
		uploading = true
		go func() {
			err := link.Post(ctx, "sightings", batch, nil)
			busy <- func() {
				uploading = false
				if err != nil {
					fmt.Fprintln(os.Stderr, "curvefew:", err)
					return
				}
				done()
			}
		}()
	}
	err = s.Read(ctx, t, func() {
		missed += int(s.Missed())
		select {
		case f := <-busy:
			f()
			dirty = true
		default:
		}
		if link != nil && !uploading && time.Since(sent) > time.Minute {
			sent = time.Now()
			upload(ctx)
		}
		if dirty && time.Since(saved) > 10*time.Second {
			saved, dirty = time.Now(), false
			if err := rec.Save(*out); err != nil {
				fmt.Fprintln(os.Stderr, "curvefew:", err)
			}
		}
	})
	t.Close()
	missed += int(s.Missed())
	if link != nil {
		last, stop := context.WithTimeout(context.Background(), 20*time.Second)
		defer stop()
		if uploading {
			(<-busy)()
		}
		if upload(last); uploading {
			(<-busy)()
		}
	}
	err = errors.Join(err, rec.Save(*out))
	fmt.Printf("\n%s, %s in %s\n", plural(seen, "connection", "connections"), plural(len(rec.Clients), "kind of client", "kinds of client"), *out)
	if missed+t.Lost+rec.Overflow > 0 {
		fmt.Printf("Too busy to see everything: %d packets and %d connections were missed.\n", missed, t.Lost+rec.Overflow)
	}
	return err
}

/* ---------- ring ---------- */

const ringHelp = `Give each client one live try on new settings, through HAProxy. If the try fails, the next
connection goes back to the old settings. Nothing is decrypted.

  curvefew ring plan --listen :443 --old 10.0.0.5:8443 --new 10.0.0.5:9443
  curvefew ring start --for 10m
  curvefew ring status
  curvefew ring stop`

func cmdRing(ctx context.Context, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Println(ringHelp)
		return nil
	}
	f := flags("ring "+args[0], ringHelp)
	socket := "/run/haproxy/curvefew.sock"
	if args[0] != "plan" {
		f.StringVar(&socket, "socket", socket, "HAProxy's control socket")
	}
	switch args[0] {
	case "plan":
		return ringPlan(f, args[1:])
	case "start":
		return ringStart(ctx, f, &socket, args[1:])
	case "stop":
		if _, err := parse(f, args[1:]); err != nil {
			return err
		}
		if err := ring.NewControl(socket).Close(ctx); err != nil {
			return err
		}
		fmt.Println("The window is closed. Every new connection gets the old settings.")
		return nil
	case "status":
		if _, err := parse(f, args[1:]); err != nil {
			return err
		}
		s, err := ring.NewControl(socket).Status(ctx)
		if err != nil {
			return err
		}
		if s.Open {
			fmt.Println("A window is open.")
		} else {
			fmt.Println("No window is open. Every client gets the old settings.")
		}
		fmt.Printf("%s waiting for a try, %d tried and sent back, %d passed.\n", plural(s.Ready, "client", "clients"), s.Tried, s.Passed)
		return nil
	}
	return fmt.Errorf("ring has plan, start, status and stop, not %q", args[0])
}

func ringPlan(f *flag.FlagSet, args []string) error {
	var p ring.Plan
	f.StringVar(&p.Listen, "listen", ":443", "where clients connect")
	f.StringVar(&p.Old, "old", "", "the listener with today's settings, as host:port")
	f.StringVar(&p.New, "new", "", "a second listener with the new settings, as host:port")
	f.StringVar(&p.Door, "test-door", "", "also open this address with the new settings all the time, so partners can test themselves, such as :9444")
	f.StringVar(&p.Dir, "dir", "/etc/haproxy/curvefew", "where these files will live on the server")
	f.StringVar(&p.Socket, "socket", "/run/haproxy/curvefew.sock", "HAProxy's control socket")
	f.BoolVar(&p.Proxy, "proxy-protocol", true, "tell your servers the client's real address with the PROXY protocol")
	protect := f.String("protect", "", "a recording of clients that must never be tried")
	newConfig := f.String("new-config", "", "the new server config: clients it is predicted to refuse are never tried")
	var c common
	c.add(f)
	out := f.String("o", "curvefew-ring", "folder to write to")
	if _, err := parse(f, args); err != nil {
		return err
	}
	if *newConfig != "" {
		text, err := readConfig(*newConfig)
		if err != nil {
			return err
		}
		o, err := c.options(*newConfig, text)
		if err != nil {
			return err
		}
		sites, err := o.Parse(text)
		if err != nil {
			return err
		}
		if len(sites) == 0 {
			return fmt.Errorf("%s has no site with encryption", *newConfig)
		}
		for _, x := range o.Clients {
			for _, s := range sites {
				if !rules.Predict(x.Shape, &s.Settings).OK {
					p.Protected = append(p.Protected, x.Shape)
					break
				}
			}
		}
		fmt.Printf("%s of %d are predicted to fail, so they will never be tried.\n", plural(len(p.Protected), "client", "clients"), len(o.Clients))
	}
	if *protect != "" {
		rec, err := recording.Open(*protect)
		if err != nil {
			return err
		}
		for _, c := range rec.Clients {
			if c.Shape != nil {
				p.Protected = append(p.Protected, c.Shape)
			}
		}
	}
	cfg, err := p.Config()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	for name, text := range map[string]string{"haproxy.cfg": cfg, "curvefew.lua": ring.Lua, "protected.lst": p.ProtectedList()} {
		w, err := os.OpenFile(filepath.Join(*out, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already has a %s. Choose another folder with -o", *out, name)
		}
		if err != nil {
			return err
		}
		_, err = w.WriteString(text)
		if err := errors.Join(err, w.Close()); err != nil {
			return err
		}
	}
	fmt.Printf(`Wrote haproxy.cfg, curvefew.lua and protected.lst to %s.

1. Read haproxy.cfg. It needs HAProxy 3.2 or newer with Lua.
2. Copy the folder to %s on the load balancer and start HAProxy with it.
3. Nothing changes yet. Every client still gets the old settings.
4. When you are ready: curvefew ring start --for 10m

If you run several load balancers, each keeps its own list, so a client could be tried once on each.
`, *out, p.Dir)
	if p.Door != "" {
		fmt.Printf("Tell your partners to try %s. It always has the new settings, and it never affects their live connections.\n", p.Door)
	}
	if p.Proxy {
		fmt.Println("Your two listeners must accept the PROXY protocol. Turn this off with --proxy-protocol=false.")
	}
	return nil
}

func ringStart(ctx context.Context, f *flag.FlagSet, socket *string, args []string) error {
	length := f.Duration("for", 10*time.Minute, "how long the window stays open")
	warm := f.Duration("watch-first", time.Minute, "how long to only watch, so clients can show they work today")
	normal := f.Float64("normal", 0.005, "the share of connections that fail on an ordinary day")
	limit := f.Float64("odds", 1000, "stop when it is this unlikely that nothing is wrong")
	most := f.Int("max-failures", 0, "also stop at this many failures (0: no limit)")
	anyway := f.Bool("anyway", false, "open the window even on a freeze day from curvefew.yml or the dashboard")
	send := f.Bool("send", false, "show the window on your dashboard, where anyone on your team can stop it (see connect)")
	newConfig := f.String("new-config", "", "the new server config this window tests, for --results")
	results := f.String("results", "", "write which kinds of client got through to this file (see rehearse --seen-live)")
	if _, err := parse(f, args); err != nil {
		return err
	}
	config := ""
	if *results != "" {
		if *newConfig == "" {
			return errors.New("--results also needs --new-config, so the results can't be mistaken for another version")
		}
		var err error
		if config, err = readConfig(*newConfig); err != nil {
			return err
		}
	}
	switch {
	case *length <= 0 || *length > 24*time.Hour:
		return errors.New("--for must be between a moment and 24h")
	case *warm < 0:
		return errors.New("--watch-first cannot be negative")
	case !(*normal > 0 && *normal <= 0.2):
		return errors.New("--normal must be above 0 and at most 0.2")
	case !(*limit >= 20):
		return errors.New("--odds must be at least 20")
	}
	if p, err := project.Load(project.Name); err == nil {
		if r := p.Frozen(time.Now(), time.Now().Add(*warm+*length)); r != "" && !*anyway {
			return fmt.Errorf("%s has a freeze for %s. Wait, or add --anyway", project.Name, r)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c := ring.NewControl(*socket)
	if *warm > 0 {
		fmt.Printf("Watching for %s first. Only clients that work today will be tried.\n", *warm)
	}
	fmt.Println("Press Ctrl+C to close the window at any time.")
	var follow func(context.Context, ring.Count, bool) string
	if *send {
		link, err := openLink()
		if err != nil {
			return err
		}
		follow = followWindow(link, time.Now().Add(*warm+*length), *anyway)
	}
	n, err := c.Run(ctx, ring.Window{Follow: follow, For: *length, Warm: *warm, Bet: ring.NewBet(*normal, *limit), MaxFail: *most, Tell: func(n ring.Count, e ring.Event) {
		if e.Result != "worked" {
			fmt.Printf("%s  client %s failed its try and goes back to the old settings (%d of %d so far)\n", time.Now().Format(time.TimeOnly), strings.ToLower(e.Shape[:min(8, len(e.Shape))]), n.Failed, n.Tried)
		}
	}})
	if n.Why != "" {
		fmt.Printf("\nThe window is closed because %s.\n", n.Why)
		fmt.Printf("%s tried: %d passed, %d failed.\n", plural(n.Tried, "client", "clients"), n.Passed, n.Failed)
	}
	if *results != "" && n.Tried > 0 {
		err = errors.Join(err, saveLive(*results, config, n.Opened, n.PassShapes, n.FailShapes))
	}
	if err != nil {
		return err
	}
	if n.Failed > 0 {
		return errFound
	}
	return nil
}

/* ---------- mcp ---------- */

func cmdMCP(ctx context.Context, args []string) error {
	f := flags("mcp", "Serve Curvefew's tools to an AI coding agent on standard input and output. The tools can read but not change anything.")
	var c common
	f.StringVar(&c.clients, "clients", "", "your recording (default: the built-in programs)")
	if _, err := parse(f, args); err != nil {
		return err
	}
	var o rehearse.Options
	if err := fillClients(&o, c.clients, nil, false); err != nil {
		return err
	}
	if c.clients != "" {
		over := rehearse.Options{Family: rules.SSH}
		if err := fillClients(&over, c.clients, nil, false); err != nil {
			over.SSH = report.SSHLab() // the recording is about TLS only
		}
		o.SSH = over.SSH
	}
	return mcp.Serve(ctx, os.Stdin, os.Stdout, version, o.Clients, o.SSH)
}
