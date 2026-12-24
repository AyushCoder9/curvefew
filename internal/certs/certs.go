// Package certs makes throwaway certificates. They stand in for the real ones during a rehearsal, so
// nobody ever has to hand over a private key.
package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/AyushCoder9/curvefew/internal/rules"
)

// Host is the name on every throwaway certificate.
const Host = "rehearsal.test"

// Pair is a certificate and key, both in memory and as PEM for servers that read files.
type Pair struct {
	TLS     tls.Certificate
	CertPEM []byte
	KeyPEM  []byte
}

var (
	mu   sync.Mutex
	made = map[string]*Pair{}
)

// Make returns a throwaway pair of the given kind. Pairs are reused while the program runs.
func Make(kind string) (*Pair, error) {
	mu.Lock()
	defer mu.Unlock()
	if p := made[kind]; p != nil {
		return p, nil
	}
	key, err := newKey(kind)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "Curvefew rehearsal, not a real certificate"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), DNSNames: []string{Host},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	p := &Pair{
		TLS:     tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf},
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
	}
	made[kind] = p
	return p, nil
}

// SSHKey returns a throwaway host key in a form OpenSSH reads.
func SSHKey(kind string) ([]byte, error) {
	if kind != "ed25519" {
		p, err := Make(kind)
		if err != nil {
			return nil, err
		}
		switch k := p.TLS.PrivateKey.(type) {
		case *rsa.PrivateKey:
			return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), nil
		case *ecdsa.PrivateKey:
			b, err := x509.MarshalECPrivateKey(k)
			return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), err
		}
		return nil, fmt.Errorf("SSH has no host keys of type %q", kind)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// OpenSSH's own format (PROTOCOL.key), without a passphrase.
	text := func(parts ...[]byte) (out []byte) {
		for _, p := range parts {
			out = append(binary.BigEndian.AppendUint32(out, uint32(len(p))), p...)
		}
		return out
	}
	kindName := []byte("ssh-ed25519")
	private := append([]byte{1, 2, 3, 4, 1, 2, 3, 4}, text(kindName, pub, key, nil)...) // the first number twice, as a check
	for i := byte(1); len(private)%8 != 0; i++ {
		private = append(private, i)
	}
	b := append([]byte("openssh-key-v1\x00"), text([]byte("none"), []byte("none"), nil)...)
	b = append(append(b, 0, 0, 0, 1), text(text(kindName, pub), private)...)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b}), nil
}

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case rules.CertP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case rules.CertP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case rules.CertRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case rules.CertRSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case rules.CertRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case rules.CertMLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	}
	return nil, fmt.Errorf("unknown certificate kind %q", kind)
}

// TLS returns throwaway certificates for a list of kinds.
func TLS(kinds []string) ([]tls.Certificate, error) {
	var out []tls.Certificate
	for _, k := range kinds {
		p, err := Make(k)
		if err != nil {
			return nil, err
		}
		out = append(out, p.TLS)
	}
	return out, nil
}

// Kind reads a public certificate and names its key type. The private key is not needed.
func Kind(certPEM []byte) (string, error) {
	for rest := bytes.TrimSpace(certPEM); len(rest) > 0; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return "", err
		}
		switch k := c.PublicKey.(type) {
		case *ecdsa.PublicKey:
			switch k.Curve {
			case elliptic.P256():
				return rules.CertP256, nil
			case elliptic.P384():
				return rules.CertP384, nil
			}
			return "", fmt.Errorf("certificates on %s are not supported yet", k.Curve.Params().Name)
		case *rsa.PublicKey:
			switch n := k.N.BitLen(); {
			case n >= 4096:
				return rules.CertRSA4096, nil
			case n >= 3072:
				return rules.CertRSA3072, nil
			}
			return rules.CertRSA2048, nil
		case *mldsa.PublicKey:
			return rules.CertMLDSA65, nil
		}
		return "", fmt.Errorf("unsupported key type %s", c.PublicKeyAlgorithm)
	}
	return "", fmt.Errorf("no certificate found")
}
