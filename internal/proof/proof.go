// Package proof signs rehearsal results so anyone can check them later without trusting us.
//
// A record is an in-toto statement in a DSSE envelope with two signatures, Ed25519 and ML-DSA-65.
// Both must hold, so the record stays sound if either algorithm is broken one day.
package proof

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	payloadType   = "application/vnd.in-toto+json"
	statementType = "https://in-toto.io/Statement/v1"
	predicateType = "https://curvefew.vercel.app/rehearsal/v1"
)

// Key signs records.
type Key struct {
	ed ed25519.PrivateKey
	pq *mldsa.PrivateKey
}

// Public is what others need to check them.
type Public struct {
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

// NewKey makes a key from fresh randomness.
func NewKey() (*Key, error) {
	seed := make([]byte, 64)
	rand.Read(seed)
	return KeyFrom(seed)
}

// KeyFrom rebuilds a key from its 64-byte seed.
func KeyFrom(seed []byte) (*Key, error) {
	if len(seed) != 64 {
		return nil, errors.New("a signing seed is 64 bytes")
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
	if err != nil {
		return nil, err
	}
	return &Key{ed: ed25519.NewKeyFromSeed(seed[:32]), pq: pq}, nil
}

// Seed is the secret to store.
func (k *Key) Seed() []byte { return append(append([]byte{}, k.ed.Seed()...), k.pq.Bytes()...) }

func (k *Key) Public() Public {
	e := base64.StdEncoding
	return Public{e.EncodeToString(k.ed.Public().(ed25519.PublicKey)), e.EncodeToString(k.pq.PublicKey().Bytes())}
}

// Raw signs two messages, one with each method.
func (k *Key) Raw(forEd, forPQ []byte) (ed, pq []byte) {
	pq, err := k.pq.SignDeterministic(forPQ, nil)
	if err != nil {
		panic(err) // only possible with a broken key, which KeyFrom refuses
	}
	return ed25519.Sign(k.ed, forEd), pq
}

// ID is a short name for a public key pair.
func (p Public) ID() string {
	h := sha256.Sum256([]byte(p.Ed25519 + "|" + p.MLDSA65))
	return hex.EncodeToString(h[:8])
}

// Statement is the readable content of a record.
type Statement struct {
	Type          string          `json:"_type"`
	Subject       []Subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// Subject names the settings a record is about, by their SHA-256.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Signature is one of the two on an envelope.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// Envelope is a signed record.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// message is DSSE's pre-authentication encoding.
func message(kind string, body []byte) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(kind)) + " " + kind + " " + strconv.Itoa(len(body)) + " " + string(body))
}

// Predicate is what a rehearsal record says.
type Predicate struct {
	When    time.Time `json:"when"`
	Tool    string    `json:"tool"`
	Results any       `json:"results"`
}

// Sign makes a record about a settings file.
func (k *Key) Sign(name string, settings []byte, p Predicate) (*Envelope, error) {
	pred, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(settings)
	body, err := json.Marshal(Statement{statementType, []Subject{{name, map[string]string{"sha256": hex.EncodeToString(sum[:])}}}, predicateType, pred})
	if err != nil {
		return nil, err
	}
	m := message(payloadType, body)
	pq, err := k.pq.SignDeterministic(m, nil)
	if err != nil {
		return nil, err
	}
	e, id := base64.StdEncoding, k.Public().ID()
	return &Envelope{payloadType, e.EncodeToString(body), []Signature{
		{"ed25519:" + id, e.EncodeToString(ed25519.Sign(k.ed, m))},
		{"mldsa65:" + id, e.EncodeToString(pq)},
	}}, nil
}

// Check verifies both signatures and returns the content.
func Check(env *Envelope, pub Public) (*Statement, error) {
	e := base64.StdEncoding
	body, err := e.DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("the record's content is damaged")
	}
	edKey, err1 := e.DecodeString(pub.Ed25519)
	pqRaw, err2 := e.DecodeString(pub.MLDSA65)
	if err1 != nil || err2 != nil || len(edKey) != ed25519.PublicKeySize {
		return nil, errors.New("the public key is damaged")
	}
	pqKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pqRaw)
	if err != nil {
		return nil, errors.New("the public key is damaged")
	}
	m, id := message(env.PayloadType, body), pub.ID()
	var ed, pq bool
	for _, s := range env.Signatures {
		sig, err := e.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		switch s.KeyID {
		case "ed25519:" + id:
			ed = ed || ed25519.Verify(edKey, m, sig)
		case "mldsa65:" + id:
			pq = pq || mldsa.Verify(pqKey, m, sig, nil) == nil
		}
	}
	switch {
	case !ed && !pq:
		return nil, errors.New("both signatures fail. The record was changed, or signed by someone else")
	case !ed:
		return nil, errors.New("the Ed25519 signature fails")
	case !pq:
		return nil, errors.New("the ML-DSA-65 signature fails")
	}
	var s Statement
	if err := json.Unmarshal(body, &s); err != nil {
		return nil, err
	}
	if s.Type != statementType || s.PredicateType != predicateType {
		return nil, fmt.Errorf("this is not a Curvefew record")
	}
	return &s, nil
}

// Digest is the fingerprint a record uses for a settings file.
func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
