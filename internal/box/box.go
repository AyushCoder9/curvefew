// Package box runs a real server, with a person's real settings, where it can do no harm: a container
// without a network, privileges, a writable disk or their private key.
package box

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/certs"
	"github.com/AyushCoder9/curvefew/internal/rules"
)

// NGINXImage is used when the person does not name their own version.
const NGINXImage = "nginx:1.31-alpine-slim"

// SSHImage is OpenSSH's server. The project has no image of its own.
const SSHImage = "linuxserver/openssh-server:version-10.3_p1-r2"

// Server is a running container.
type Server struct {
	id    string
	dir   string
	ports map[int]string // container port to local address
}

// Address is where a container port can be reached from this machine.
func (s *Server) Address(port int) string { return s.ports[port] }

// Dial connects to a container port.
func (s *Server) Dial(ctx context.Context, port int) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", s.ports[port])
	if err == nil {
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	}
	return c, err
}

// Close stops and removes the container.
func (s *Server) Close() {
	_ = exec.Command("docker", "rm", "-f", s.id).Run()
	_ = os.RemoveAll(s.dir)
}

// ErrNoDocker means Docker is missing or not running.
var ErrNoDocker = errors.New("Docker is not running. Start it, or use --rules-only for a prediction without the real server")

// WriteCerts puts a throwaway pair for each kind into dir.
func WriteCerts(dir string, kinds []string) error {
	for _, k := range kinds {
		p, err := certs.Make(k)
		if err != nil {
			return err
		}
		if err := errors.Join(os.WriteFile(filepath.Join(dir, k+".pem"), p.CertPEM, 0o644), os.WriteFile(filepath.Join(dir, k+".key"), p.KeyPEM, 0o644),
			os.WriteFile(filepath.Join(dir, k+".both.pem"), append(append([]byte{}, p.CertPEM...), p.KeyPEM...), 0o644)); err != nil {
			return err
		}
	}
	return nil
}

// NGINX starts nginx with the given config. Certificates are expected at /box/<kind>.pem and .key.
func NGINX(ctx context.Context, image, config string, ports []int) (*Server, error) {
	if image == "" {
		image = NGINXImage
	}
	return start(ctx, image, map[string]string{"nginx.conf": config}, ports, []string{"nginx", "-c", "/box/nginx.conf", "-g", "daemon off;"})
}

// Serve starts whichever server the config is for.
func Serve(ctx context.Context, family, image, config string, ports []int) (*Server, error) {
	switch family {
	case rules.HAProxy:
		if image == "" {
			image = "haproxy:3.3-alpine"
		}
		return start(ctx, image, map[string]string{"haproxy.cfg": config}, ports, []string{"haproxy", "-f", "/box/haproxy.cfg"})
	case rules.Envoy:
		if image == "" {
			image = "envoyproxy/envoy:distroless-v1.40.2"
		}
		return start(ctx, image, map[string]string{"envoy.json": config}, ports, []string{"envoy", "-c", "/box/envoy.json", "--log-level", "error", "--concurrency", "2", "--disable-hot-restart"})
	}
	switch family {
	case rules.Caddy:
		if image == "" {
			image = "caddy:2-alpine"
		}
		// The packaged program carries a special permission, which a container without privileges refuses to run. A copy does not.
		return start(ctx, image, map[string]string{"Caddyfile": config}, ports, []string{"sh", "-c", "cp $(command -v caddy) /exec/caddy && HOME=/tmp exec /exec/caddy run --config /box/Caddyfile --adapter caddyfile"})
	case rules.SSH:
		if image == "" {
			image = SSHImage
		}
		// OpenSSH refuses keys that others can read, and must be started by its full path. Since 9.8 it also
		// shuts out an address that keeps hanging up early, which is all we ever do. Older versions do not know that setting.
		return start(ctx, image, map[string]string{"sshd_config": config}, ports, []string{"sh", "-c", "mkdir /tmp/keys && cp /box/ssh/* /tmp/keys/ && chmod 600 /tmp/keys/* && S=$(command -v sshd.pam || command -v sshd) && cp /box/sshd_config /tmp/c && echo 'PerSourcePenalties no' >> /tmp/c && if ! $S -t -f /tmp/c 2>/dev/null; then cp /box/sshd_config /tmp/c; fi && exec $S -D -e -f /tmp/c"})
	}
	return NGINX(ctx, image, config, ports)
}

// Files starts HAProxy with a config and the files it loads from /box.
func Files(ctx context.Context, files map[string]string, ports []int) (*Server, error) {
	return start(ctx, "haproxy:3.3-alpine", files, ports, []string{"haproxy", "-f", "/box/haproxy.cfg"})
}

// A name that starts with a dash would be read by Docker as an option.
var imageName = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._:/@-]{0,250}$`)

func start(ctx context.Context, image string, files map[string]string, ports []int, command []string) (*Server, error) {
	if !imageName.MatchString(image) {
		return nil, fmt.Errorf("%q is not a Docker image name", image)
	}
	if err := exec.CommandContext(ctx, "docker", "version", "--format", "ok").Run(); err != nil {
		return nil, ErrNoDocker
	}
	dir, err := os.MkdirTemp("", "curvefew-")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chmod(dir, 0o755), WriteCerts(dir, rules.CertKinds)); err != nil {
		return nil, err
	}
	if files["sshd_config"] != "" {
		if err := writeHostKeys(filepath.Join(dir, "ssh")); err != nil {
			return nil, err
		}
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			return nil, err
		}
	}
	tag := make([]byte, 6)
	rand.Read(tag)
	s := &Server{id: "curvefew-" + hex.EncodeToString(tag), dir: dir, ports: map[int]string{}}
	args := []string{"run", "-d", "--name", s.id, "--label", "curvefew=box",
		"--read-only", "--tmpfs", "/tmp:size=16m,mode=1777", "--tmpfs", "/var/cache/nginx:size=16m,mode=1777", "--tmpfs", "/run:size=1m,mode=1777",
		"--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", "256m", "--cpus", "2", "--pids-limit", "256", "-v", dir + ":/box:ro"}
	if files["Caddyfile"] != "" {
		args = append(args, "--tmpfs", "/exec:size=96m,mode=1777,exec")
	}
	for _, p := range ports {
		args = append(args, "-p", "127.0.0.1::"+strconv.Itoa(p))
	}
	args = append(append(args, "--entrypoint", command[0], image), command[1:]...)
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		s.Close()
		return nil, fmt.Errorf("could not start %s: %s", image, strings.TrimSpace(stderr.String()))
	}
	for _, p := range ports {
		out, err := exec.CommandContext(ctx, "docker", "port", s.id, strconv.Itoa(p)+"/tcp").Output()
		if err != nil {
			err = s.why(image)
			s.Close()
			return nil, err
		}
		s.ports[p] = strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	}
	if err := s.wait(ctx, image, ports); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// writeHostKeys makes one throwaway key of each type.
func writeHostKeys(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	for name, kind := range map[string]string{"rsa": rules.CertRSA3072, "ecdsa": rules.CertP256, "ed25519": "ed25519"} {
		b, err := certs.SSHKey(kind)
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), b, 0o644)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) why(image string) error {
	out, _ := exec.Command("docker", "logs", "--tail", "5", s.id).CombinedOutput()
	return fmt.Errorf("%s did not accept these settings: %s", image, strings.TrimSpace(string(out)))
}

// listening asks from inside the container, or, for images without a shell, by saying something that is
// not TLS and waiting for the server to object.
func (s *Server) listening(ctx context.Context, ports []int) bool {
	out, err := exec.CommandContext(ctx, "docker", "exec", s.id, "cat", "/proc/net/tcp", "/proc/net/tcp6").Output()
	if err == nil {
		for _, p := range ports {
			if !strings.Contains(string(out), fmt.Sprintf(":%04X ", p)) {
				return false
			}
		}
		return true
	}
	for _, p := range ports {
		c, err := net.DialTimeout("tcp", s.ports[p], time.Second)
		if err != nil {
			return false
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c.Write([]byte("hello\r\n\r\n"))
		n, _ := c.Read(make([]byte, 1))
		c.Close()
		if n == 0 {
			return false
		}
	}
	return true
}

func (s *Server) wait(ctx context.Context, image string, ports []int) error {
	for range 100 {
		up, _ := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}}", s.id).Output()
		if strings.TrimSpace(string(up)) == "false" {
			return s.why(image)
		}
		// Docker accepts connections before the program inside listens, so look for the listening sockets.
		if s.listening(ctx, ports) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(60 * time.Millisecond):
		}
	}
	return s.why(image)
}
