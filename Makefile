GO ?= go
VERSION ?= dev
VERSION_VAR := github.com/KuronekoServer/http-proxy-public/internal/version.Version
LDFLAGS := -s -w -X $(VERSION_VAR)=$(VERSION)

.PHONY: build check linux
build:
	mkdir -p dist
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/kproxy$(shell $(GO) env GOEXE) ./cmd/kproxy

check:
	$(GO) mod verify
	$(GO) vet ./...
	$(GO) test ./...

linux:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/kproxy-linux-amd64 ./cmd/kproxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/kproxy-linux-arm64 ./cmd/kproxy
