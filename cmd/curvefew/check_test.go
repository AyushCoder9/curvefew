package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The hardest case from "Nothing Breaks": sshd_config does not change at all, and a new drop-in file next
// to it takes post-quantum protection away.
func TestCheckSeesADropIn(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write := func(name, text string) {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) {
		c := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@t.invalid", "-c", "core.hooksPath=/dev/null"}, args...)...)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	run("init", "-q", "-b", "main")
	write("curvefew.yml", "configs: [{path: ssh/sshd_config, server: ssh}]\n")
	write("ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256\n")
	run("add", ".")
	run("commit", "-qm", "today")
	if err := cmdCheck(t.Context(), []string{"--base", "main", "--rules-only"}); err != nil {
		t.Fatalf("nothing changed, but: %v", err)
	}
	write("ssh/sshd_config.d/10-hardening.conf", "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256\n")
	if err := cmdCheck(t.Context(), []string{"--base", "main", "--rules-only", "--comment", "out.md"}); err != errFound {
		t.Fatalf("the drop-in was not caught: %v", err)
	}
	b, _ := os.ReadFile("out.md")
	if s := string(b); !strings.Contains(s, "quietly lose post-quantum") || !strings.Contains(s, "10-hardening.conf") || strings.Contains(s, " @openssh") {
		t.Errorf("comment: %s", s)
	}
}
