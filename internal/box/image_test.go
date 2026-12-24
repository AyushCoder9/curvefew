package box

import (
	"strings"
	"testing"
)

func TestImageNames(t *testing.T) {
	for _, bad := range []string{"-v/:/host", "--privileged", "nginx --privileged", "nginx\n-v", "../x", " nginx"} {
		if _, err := start(t.Context(), bad, nil, nil, []string{"x"}); err == nil || !strings.Contains(err.Error(), "not a Docker image") {
			t.Errorf("%q was accepted: %v", bad, err)
		}
	}
	for _, good := range []string{"nginx:1.31-alpine-slim", "ghcr.io/a/b@sha256:00ff", "localhost:5000/x_y:1"} {
		if !imageName.MatchString(good) {
			t.Errorf("%q was refused", good)
		}
	}
}
