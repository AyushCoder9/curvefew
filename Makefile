export GOTOOLCHAIN = go1.27.5

.PHONY: engine test real release
engine: ## build the browser engine
	GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o web/public/engine/curvefew.wasm ./wasm
	install -m 644 "$$(go env GOROOT)/lib/wasm/wasm_exec.js" web/public/engine/wasm_exec.js

test: ## everything that needs no Docker
	go vet ./cmd/... ./internal/... && go test ./cmd/... ./internal/...

real: ## compare the rules with real servers (needs Docker)
	CURVEFEW_DOCKER=1 go test -count=1 -timeout 40m ./internal/box ./internal/ring ./internal/rehearse -v

VERSION ?= dev
release: ## programs for every system, with checksums
	mkdir -p dist
	for t in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64; do \
	  GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" \
	    -o dist/curvefew-$${t%/*}-$${t#*/}$$( [ $${t%/*} = windows ] && echo .exe ) ./cmd/curvefew || exit 1; done
	cd dist && shasum -a 256 curvefew-* > SHA256SUMS
