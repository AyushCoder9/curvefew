// Command curvefew helps you retire old encryption without locking anyone out.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
)

// version is set when a release is built.
var version = "dev"

type command struct {
	name, args, about string
	run               func(ctx context.Context, args []string) error
}

var commands = []command{
	{"init", "", "write a starter curvefew.yml", cmdInit},
	{"log-line", "nginx|haproxy", "print the log setting that lets Curvefew see your clients", cmdLogLine},
	{"record", "<file>...", "read clients from server logs or Wireshark captures", cmdRecord},
	{"listen", "", "a test address: point a program at it to see what it offers", cmdListen},
	{"run", "-- <command>", "record what your own program offers when it calls others", cmdRun},
	{"rehearse", "<old> <new>", "see who a change would lock out or weaken", cmdRehearse},
	{"notice", "<old> <new>", "write a message for the owner of each affected client", cmdNotice},
	{"check", "", "rehearse every changed config in a pull request", cmdCheck},
	{"strictest", "<config>", "find the tightest settings that lose nobody", cmdStrictest},
	{"unused", "<config>", "list the settings nobody needs any more", cmdUnused},
	{"inventory", "<config>", "write a CycloneDX list of the encryption in use", cmdInventory},
	{"audit", "<config>...", "gather the evidence for a yearly encryption review", cmdAudit},
	{"verify", "<record>", "check a signed record", cmdVerify},
	{"watch", "", "note new kinds of client as they connect (Linux)", cmdWatch},
	{"ring", "plan|start|stop|status", "give each client one live try on new settings", cmdRing},
	{"connect", "<code>", "link a watcher to a dashboard", cmdConnect},
	{"mcp", "", "serve these tools to an AI coding agent", cmdMCP},
}

// errFound means the command worked and the answer is bad news.
var errFound = errors.New("")

func init() { // "go install ...@v1.2.3" sets no flag, but Go remembers the version
	if b, ok := debug.ReadBuildInfo(); ok && version == "dev" && strings.HasPrefix(b.Main.Version, "v") && !strings.HasPrefix(b.Main.Version, "v0.0.0-") {
		version = b.Main.Version
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "Curvefew helps you retire old encryption without locking anyone out.")
	fmt.Fprintln(w)
	for _, c := range commands {
		fmt.Fprintf(w, "  curvefew %-34s %s\n", c.name+" "+c.args, c.about)
	}
	fmt.Fprintln(w, "\nAdd -h to any command for its options. Nothing leaves this machine unless you run connect.")
}

func main() {
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		usage(os.Stdout)
		return
	}
	if os.Args[1] == "version" || os.Args[1] == "--version" {
		fmt.Println("curvefew", version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, c := range commands {
		if c.name != os.Args[1] {
			continue
		}
		err := c.run(ctx, os.Args[2:])
		switch {
		case err == nil, errors.Is(err, flag.ErrHelp):
			return
		case errors.Is(err, errFound):
			stop()
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "curvefew:", err)
		stop()
		os.Exit(2)
	}
	fmt.Fprintf(os.Stderr, "curvefew: there is no command %q\n\n", os.Args[1])
	usage(os.Stderr)
	os.Exit(2)
}

func flags(name, about string) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.Usage = func() {
		fmt.Fprintf(f.Output(), "%s\n\nOptions:\n", about)
		f.PrintDefaults()
	}
	return f
}

// parse lets options come before or after the plain arguments.
func parse(f *flag.FlagSet, args []string) ([]string, error) {
	var plain []string
	for {
		if err := f.Parse(args); err != nil {
			return nil, err
		}
		args = f.Args()
		if len(args) == 0 {
			return plain, nil
		}
		plain = append(plain, args[0])
		args = args[1:]
	}
}
