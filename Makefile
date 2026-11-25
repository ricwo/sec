VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
BINDIR ?= $(HOME)/.local/bin
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64

.PHONY: build test lint install dist ui clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/sec ./cmd/sec

test:
	go test -race ./...

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go run honnef.co/go/tools/cmd/staticcheck@latest ./...
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Replaces (never writes through) whatever is at $(BINDIR)/sec, including a symlink.
install: build
	mkdir -p $(BINDIR)
	rm -f $(BINDIR)/sec
	cp bin/sec $(BINDIR)/sec

dist:
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		echo "dist/sec-$$os-$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/sec-$$os-$$arch ./cmd/sec || exit 1; \
	done

# Rebuild the page `sec ui` serves. The result is committed, so this is needed
# only after changing ui/.
ui:
	cd ui && npm ci --ignore-scripts --no-audit --no-fund && npm run build

clean:
	rm -rf bin dist
