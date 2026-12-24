package site

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AyushCoder9/curvefew/internal/proof"
)

func TestOnlySafeAddresses(t *testing.T) {
	for _, bad := range []string{"http://example.com", "https://", "ftp://x", "https://a.test/path", "https://u:p@a.test", "a.test"} {
		if _, err := Check(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	for _, good := range []string{"https://a.test", "https://a.test/", "http://127.0.0.1:3000", "http://localhost:3000"} {
		if _, err := Check(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

// A redirect must not carry signed data somewhere else.
func TestDoesNotFollowRedirects(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	k, _ := proof.NewKey()
	if err := (&Link{Site: s.URL, Key: k}).Post(t.Context(), "sightings", 1, nil); err == nil || reached {
		t.Errorf("err=%v reached=%v", err, reached)
	}
}
