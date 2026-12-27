BIN ?= xlate
GO  ?= go

.PHONY: all build run fmt fmt-check vet lint test test-race e2e livetest cover bench load docs-check docker demo demo-stop vuln check clean

all: check build

build:
	$(GO) build -o $(BIN) .

run: build
	./$(BIN) -listen :8080

fmt:
	gofmt -w .

fmt-check:
	@out="$$("$$($(GO) env GOROOT)/bin/gofmt" -l .)"; \
	if [ -n "$$out" ]; then echo "gofmt required:"; echo "$$out"; exit 1; fi

vet:
	$(GO) vet ./...
	$(GO) vet -tags e2e ./...
	$(GO) vet -tags tutorial ./...
	cd livetest && $(GO) vet .
	cd demo/upstream && $(GO) vet .

# staticcheck is not vendored; install the version CI uses with
#   go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
lint:
	staticcheck -checks=all ./...

# Unit, validation and regression tests.
test:
	$(GO) test ./...

test-race:
	$(GO) test -race -count=1 ./...

# End-to-end: builds the binary and drives it as a subprocess.
e2e:
	$(GO) test -tags e2e -count=1 -timeout 10m ./...

# The binary between two partners on real ports. See livetest/README.md.
livetest: build
	cd livetest && XLATE_BIN=../$(BIN) $(GO) run .

cover:
	$(GO) test -covermode=atomic -coverprofile=cover.out ./...
	$(GO) tool cover -func=cover.out | tail -n 1

bench:
	$(GO) test -bench . -benchmem -benchtime 2s -run '^$$' ./...

# Runs the commands in TUTORIAL.md against a real server and holds every answer
# against the one the document shows, so neither can change without the other.
docs-check:
	$(GO) test -tags tutorial -run TestTutorialTranscript -count=1 -v ./...

# Sustained throughput and latency spread at several concurrency levels.
load:
	XLATE_LOAD=1 $(GO) test -run TestLoadProfile -v -timeout 10m ./...

# A fully populated demo: gateway, mock destination, dummy accounts and
# traffic. MINUTES=5 spreads the traffic so the dashboard chart has a
# profile instead of one spike. See demo/README.md.
VERSION := $(shell sed -n 's/^const version = "\(.*\)"/\1/p' main.go)

docker:
	docker build -t xlate:$(VERSION) -t xlate:latest .

demo:
	MINUTES=$(or $(MINUTES),1) ./demo/demo.sh

demo-stop:
	./demo/stop.sh --purge

# govulncheck is not vendored; install the version CI uses with
#   go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
vuln:
	govulncheck ./...

# The gate CI runs.
check: fmt-check vet test-race e2e docs-check livetest

clean:
	rm -f $(BIN) $(BIN).exe cover.out
