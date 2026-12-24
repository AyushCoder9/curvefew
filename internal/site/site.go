// Package site sends results to a Curvefew dashboard. It is only used when the person asks for it.
//
// Requests follow RFC 9421 (HTTP Message Signatures) and carry two signatures over the same parts, one
// Ed25519 and one ML-DSA-65. The site accepts a request only if both hold.
package site

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/AyushCoder9/curvefew/internal/proof"
)

// Default is the public dashboard.
const Default = "https://curvefew.vercel.app"

// Link is a connection to one dashboard.
type Link struct {
	Site string
	ID   string // this connection, as the dashboard calls it
	Key  *proof.Key
}

// Check makes sure an address is safe to send to.
func Check(site string) (string, error) {
	u, err := url.Parse(strings.TrimRight(site, "/"))
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return "", fmt.Errorf("%q is not a site address", site)
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("the site address must start with https://")
	}
	return u.Scheme + "://" + u.Host, nil
}

var client = &http.Client{
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Sign adds both signatures to a request.
func Sign(r *http.Request, body []byte, key *proof.Key, now time.Time) {
	b64 := base64.StdEncoding
	sum := sha256.Sum256(body)
	digest := "sha-256=:" + b64.EncodeToString(sum[:]) + ":"
	r.Header.Set("Content-Digest", digest)
	n := make([]byte, 18)
	rand.Read(n)
	nonce := base64.RawURLEncoding.EncodeToString(n)
	params := func(alg string) string {
		return fmt.Sprintf(`("@method" "@target-uri" "content-digest");created=%d;nonce="%s";keyid="%s";alg="%s"`, now.Unix(), nonce, key.Public().ID(), alg)
	}
	base := func(p string) []byte {
		return fmt.Appendf(nil, "\"@method\": %s\n\"@target-uri\": %s\n\"content-digest\": %s\n\"@signature-params\": %s", r.Method, r.URL, digest, p)
	}
	ed, pq := params("ed25519"), params("ml-dsa-65")
	one, two := key.Raw(base(ed), base(pq))
	r.Header.Set("Signature-Input", "ed="+ed+", pq="+pq)
	r.Header.Set("Signature", "ed=:"+b64.EncodeToString(one)+":, pq=:"+b64.EncodeToString(two)+":")
}

func (l *Link) post(ctx context.Context, what string, in, out any, prepare func(*http.Request, []byte)) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, l.Site+"/api/v1/"+what, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "curvefew")
	prepare(r, body)
	res, err := client.Do(r)
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", l.Site, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var said struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &said) != nil || said.Error == "" {
			said.Error = res.Status
		}
		return fmt.Errorf("the dashboard refused: %.200s", said.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Post sends a signed request.
func (l *Link) Post(ctx context.Context, what string, in, out any) error {
	return l.post(ctx, what, in, out, func(r *http.Request, body []byte) { Sign(r, body, l.Key, time.Now()) })
}

// GitHub sends a request with the identity token GitHub gives to a running workflow, so no secret is stored.
func GitHub(ctx context.Context, to string, what string, in any) error {
	ask, bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if ask == "" || bearer == "" {
		return errors.New("GitHub gave this workflow no identity token. Add this to it: permissions: { id-token: write }")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, ask+"&audience="+url.QueryEscape(to), nil)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+bearer)
	res, err := client.Do(r)
	if err != nil {
		return errors.New("could not get GitHub's identity token")
	}
	defer res.Body.Close()
	var token struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&token); err != nil || token.Value == "" {
		return errors.New("could not get GitHub's identity token")
	}
	return (&Link{Site: to}).post(ctx, what, in, nil, func(r *http.Request, _ []byte) { r.Header.Set("Authorization", "Bearer "+token.Value) })
}
