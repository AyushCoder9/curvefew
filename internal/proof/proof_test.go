package proof

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestRecord(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := k.Sign("nginx.conf", []byte("ssl on"), Predicate{time.Now(), "test", map[string]int{"locked-out": 0}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(env, k.Public()); err != nil {
		t.Fatal(err)
	}
	again, err := KeyFrom(k.Seed())
	if err != nil || again.Public() != k.Public() {
		t.Fatal("the seed does not rebuild the key")
	}
	other, _ := NewKey()
	if _, err := Check(env, other.Public()); err == nil {
		t.Error("accepted someone else's key")
	}
	for i := range env.Signatures { // each signature alone is not enough
		cut := *env
		cut.Signatures = env.Signatures[i : i+1]
		if _, err := Check(&cut, k.Public()); err == nil {
			t.Errorf("accepted only signature %d", i)
		}
	}
	body, _ := base64.StdEncoding.DecodeString(env.Payload)
	for i := 0; i < len(body); i += 17 {
		bad := *env
		b := append([]byte{}, body...)
		b[i] ^= 1
		bad.Payload = base64.StdEncoding.EncodeToString(b)
		if _, err := Check(&bad, k.Public()); err == nil {
			t.Fatalf("accepted a changed byte at %d", i)
		}
	}
}
