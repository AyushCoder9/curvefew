// Package ssh does for SSH what hello, rules, verdict and live do for TLS. SSH is simpler: each side sends
// four lists of names, and the first of the client's names that the server also has wins.
package ssh

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// Shape is what an SSH client offers. It holds no address, user name or key.
type Shape struct {
	Software string   `json:"software,omitempty"` // such as OpenSSH_9.6p1, and only for programs we know
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostKeys"`
	Ciphers  []string `json:"ciphers"`
	MACs     []string `json:"macs"`
	Back     *Back    `json:"back,omitempty"` // for the way back, when it differs
}

// Back is what a client accepts from the server when that is not what it sends.
type Back struct {
	Ciphers []string `json:"ciphers"`
	MACs    []string `json:"macs"`
}

// Limits on what we are willing to read from a stranger. RFC 4253 asks for packets up to 35,000 bytes.
const (
	MaxHello  = 48 << 10
	maxPacket = 35000
	maxBanner = 8 << 10
	maxNames  = 256
)

var (
	ErrShort    = errors.New("the message is cut short")
	ErrNotHello = errors.New("not the start of an SSH connection")
)

const (
	msgDisconnect = 1
	msgKexInit    = 20
	msgNewKeys    = 21
)

// Algorithm names are free text chosen by the client, so only known ones are kept.
const other = "other"

var (
	kexNames = strings.Fields(`mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com
		curve25519-sha256 curve25519-sha256@libssh.org curve448-sha512 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521
		ecdh-sha2-1.3.132.0.10 kexguess2@matt.ucc.asn.au
		diffie-hellman-group-exchange-sha256 diffie-hellman-group14-sha256 diffie-hellman-group15-sha512 diffie-hellman-group16-sha512
		diffie-hellman-group17-sha512 diffie-hellman-group18-sha512 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1
		diffie-hellman-group1-sha1 rsa2048-sha256 rsa1024-sha1`)
	keyNames = strings.Fields(`ssh-ed25519 ssh-ed448 ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-512 rsa-sha2-256 ssh-rsa ssh-dss
		sk-ssh-ed25519@openssh.com sk-ecdsa-sha2-nistp256@openssh.com webauthn-sk-ecdsa-sha2-nistp256@openssh.com
		ssh-ed25519-cert-v01@openssh.com ecdsa-sha2-nistp256-cert-v01@openssh.com ecdsa-sha2-nistp384-cert-v01@openssh.com
		ecdsa-sha2-nistp521-cert-v01@openssh.com sk-ssh-ed25519-cert-v01@openssh.com sk-ecdsa-sha2-nistp256-cert-v01@openssh.com
		webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com rsa-sha2-512-cert-v01@openssh.com rsa-sha2-256-cert-v01@openssh.com
		ssh-rsa-cert-v01@openssh.com ssh-dss-cert-v01@openssh.com ssh-rsa-sha224@ssh.com ssh-rsa-sha256@ssh.com ssh-rsa-sha384@ssh.com ssh-rsa-sha512@ssh.com`)
	cipherNames = strings.Fields(`chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com aes256-gcm aes128-gcm
		aes256-ctr aes192-ctr aes128-ctr 3des-ctr blowfish-ctr aes256-cbc aes192-cbc aes128-cbc rijndael-cbc@lysator.liu.se
		3des-cbc blowfish-cbc cast128-cbc arcfour256 arcfour128 arcfour twofish256-cbc twofish128-cbc twofish-cbc`)
	macNames = strings.Fields(`umac-128-etm@openssh.com umac-64-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com
		umac-128@openssh.com umac-64@openssh.com hmac-sha2-512 hmac-sha2-256 hmac-sha1-etm@openssh.com hmac-sha1 hmac-sha1-96-etm@openssh.com
		hmac-sha1-96 hmac-md5-etm@openssh.com hmac-md5 hmac-md5-96-etm@openssh.com hmac-md5-96 hmac-ripemd160 hmac-ripemd160@openssh.com
		hmac-ripemd160-etm@openssh.com hmac-sha256-2@ssh.com hmac-sha224@ssh.com hmac-sha256@ssh.com hmac-sha384@ssh.com hmac-sha512@ssh.com`)
	// These only switch on side features. They are never picked as a key exchange.
	signals = []string{"ext-info-c", "kex-strict-c-v00@openssh.com", "ext-info-s", "kex-strict-s-v00@openssh.com", "kex-strict-c", "kex-strict-s"}

	software = regexp.MustCompile(`^SSH-(?:2\.0|1\.99)-(ssh2js[0-9.]{1,12}|(?:OpenSSH|dropbear|PuTTY_Release|PuTTY|WinSCP_release|FileZilla|paramiko|AsyncSSH|libssh2|libssh|JSCH|Ruby/Net::SSH|Go|Cisco|Cyberduck|SSHJ|APACHE-SSHD|Trilead|Maverick|TeraTerm|MobaXterm|Bitvise)(?:[-_/]v?[0-9][0-9A-Za-z.]{0,11})?)(?:[^0-9A-Za-z.].*)?$`)
)

func tidy(list, known []string) []string {
	out := []string{}
	for _, n := range list {
		switch {
		case slices.Contains(signals, n):
			continue
		case !slices.Contains(known, n):
			n = other
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// line finds the version line. A server may send other lines first, and a client may not.
func line(raw []byte) (text string, rest []byte, err error) {
	i := slices.Index(raw, '\n')
	switch {
	case len(raw) >= 4 && string(raw[:4]) != "SSH-", i < 0 && len(raw) > 255:
		return "", nil, ErrNotHello
	case i < 0:
		return "", nil, ErrShort
	}
	return strings.TrimRight(string(raw[:i]), "\r"), raw[i+1:], nil
}

// packet reads one packet that is not encrypted yet. used is 0 when more bytes are needed.
func packet(b []byte) (body []byte, used int, err error) {
	if len(b) < 5 {
		return nil, 0, nil
	}
	n, pad := int(binary.BigEndian.Uint32(b)), int(b[4])
	if n < 2 || n > maxPacket || pad+1 >= n {
		return nil, 0, ErrNotHello
	}
	if len(b) < 4+n {
		return nil, 0, nil
	}
	return b[5 : 4+n-pad], 4 + n, nil
}

func proposal(body []byte) ([][]string, error) {
	if len(body) < 17 || body[0] != msgKexInit {
		return nil, ErrNotHello
	}
	b, out := body[17:], [][]string{}
	for range 8 {
		if len(b) < 4 {
			return nil, ErrShort
		}
		n := int(binary.BigEndian.Uint32(b))
		if n < 0 || n > len(b)-4 {
			return nil, ErrShort
		}
		var list []string
		if n > 0 {
			list = strings.Split(string(b[4:4+n]), ",")
		}
		if len(list) > maxNames {
			return nil, ErrNotHello
		}
		out, b = append(out, list), b[4+n:]
	}
	return out, nil
}

// Reader follows the client's side of a connection until its keys are in use.
type Reader struct {
	buf      []byte
	banner   string
	Shape    *Shape
	Finished bool // the client accepted the server's answer and switched to encryption
}

// Write takes the next bytes. After an error or once Finished, there is nothing more to learn.
func (r *Reader) Write(p []byte) error {
	if r.Finished {
		return nil
	}
	// One packet can carry the end of the handshake and a lot of data after it, so cut and don't refuse.
	if p = p[:min(len(p), MaxHello-len(r.buf))]; len(p) == 0 {
		return ErrNotHello
	}
	r.buf = append(r.buf, p...)
	if r.banner == "" {
		text, rest, err := line(r.buf)
		if errors.Is(err, ErrShort) {
			return nil
		}
		if err != nil {
			return err
		}
		if !strings.HasPrefix(text, "SSH-2.0-") && !strings.HasPrefix(text, "SSH-1.99-") {
			return ErrNotHello
		}
		r.banner, r.buf = text, rest
	}
	for !r.Finished {
		body, n, err := packet(r.buf)
		if err != nil || n == 0 {
			return err
		}
		switch {
		case r.Shape == nil:
			if r.Shape, err = shape(r.banner, body); err != nil {
				return err
			}
		case body[0] == msgNewKeys:
			r.Finished, r.buf = true, nil
			return nil
		case body[0] == msgDisconnect:
			return ErrNotHello
		}
		r.buf = r.buf[n:]
	}
	return nil
}

// Parse reads a client's version line and its first message.
func Parse(raw []byte) (*Shape, error) {
	var r Reader
	if err := r.Write(raw[:min(len(raw), MaxHello)]); err != nil && r.Shape == nil {
		return nil, err
	}
	if r.Shape == nil {
		return nil, ErrShort
	}
	return r.Shape, nil
}

func shape(banner string, body []byte) (*Shape, error) {
	l, err := proposal(body)
	if err != nil {
		return nil, err
	}
	s := &Shape{Kex: tidy(l[0], kexNames), HostKeys: tidy(l[1], keyNames), Ciphers: tidy(l[2], cipherNames), MACs: tidy(l[4], macNames)}
	if m := software.FindStringSubmatch(banner); m != nil {
		s.Software = m[1]
	}
	if b := (Back{tidy(l[3], cipherNames), tidy(l[5], macNames)}); !slices.Equal(b.Ciphers, s.Ciphers) || !slices.Equal(b.MACs, s.MACs) {
		s.Back = &b
	}
	return s, nil
}

// ID names a kind of client.
func (s *Shape) ID() string {
	h := sha256.New()
	part := func(l ...string) { h.Write([]byte(strings.Join(l, ",") + "|")) }
	part("ssh", s.Software)
	part(s.Kex...)
	part(s.HostKeys...)
	part(s.Ciphers...)
	part(s.MACs...)
	if s.Back != nil {
		part(s.Back.Ciphers...)
		part(s.Back.MACs...)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// Name is how people say it, such as OpenSSH 9.6p1.
func (s *Shape) Name() string {
	if s.Software == "" {
		return "Unknown SSH client " + s.ID()[:6]
	}
	if s.Software == "Go" {
		return "Go SSH client"
	}
	n := strings.NewReplacer("_Release_", " ", "_release_", " ", "Ruby/Net::SSH", "Ruby Net SSH", "dropbear", "Dropbear", "paramiko", "Paramiko", "JSCH", "JSch", "ssh2js", "Node ssh2 ").Replace(s.Software)
	return strings.NewReplacer("_", " ", "/", " ").Replace(strings.Replace(n, "-", " ", 1))
}
