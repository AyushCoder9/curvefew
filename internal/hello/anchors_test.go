package hello

import (
	"encoding/binary"
	"testing"
)

func TestTrustAnchorsAreWellFormed(t *testing.T) {
	for size := 4; size < 600; size++ {
		n := 0
		_, b, err := Ext{Type: extTrustAnchors, Size: size}.bytes("a.test", 0, &n)
		if err != nil || len(b) != size || int(binary.BigEndian.Uint16(b)) != size-2 {
			t.Fatalf("size %d gave %d bytes", size, len(b))
		}
		for at := 2; at < size; {
			if b[at] == 0 || at+1+int(b[at]) > size {
				t.Fatalf("size %d has a bad name at %d", size, at)
			}
			at += 1 + int(b[at])
		}
	}
}
