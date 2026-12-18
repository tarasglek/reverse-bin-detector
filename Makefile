GOVULNCHECK ?= go run golang.org/x/vuln/cmd/govulncheck@latest
PINACT ?= go run github.com/suzuki-shunsuke/pinact/v5/cmd/pinact@latest
NOTES_MAX_WORDS ?= 100

# Fixers rewrite the same files; never run targets in parallel.
.NOTPARALLEL:

.PHONY: landrun rungvx test test-guest static build check ci deps-check deps-latest modernize vulncheck release-notes

# The landrun reverse-bin-hosting ships (packaging/runtime-versions.env).
LANDRUN_VERSION = v0.2.0

landrun:
	go install github.com/zouuup/landrun/cmd/landrun@$(LANDRUN_VERSION)

# The rungvx reverse-bin-hosting ships (our fork: run passes signals to the
# guest), checked against its release's
# SHA256SUMS, into GOPATH/bin like landrun.
GVX_VERSION = v0.41.10052026121400-rb.2
GVX_ARCH = $(subst x86_64,amd64,$(subst aarch64,arm64,$(shell uname -m)))
GVX_TAR = rungvx-$(GVX_VERSION)-linux-$(GVX_ARCH).tar.gz
rungvx:
	rm -rf .rungvx && mkdir .rungvx
	cd .rungvx && curl -fsSLO https://github.com/tarasglek/gvx/releases/download/$(GVX_VERSION)/$(GVX_TAR) && \
		curl -fsSLO https://github.com/tarasglek/gvx/releases/download/$(GVX_VERSION)/SHA256SUMS && \
		grep -x "[0-9a-f]*  $(GVX_TAR)" SHA256SUMS | sha256sum -c - && tar -xzf $(GVX_TAR)
	install -m 0755 .rungvx/rungvx-$(GVX_VERSION)-linux-$(GVX_ARCH)/rungvx "$$(go env GOPATH)/bin/rungvx"
	rm -rf .rungvx

test:
	go test -race ./...

build:
	go build .

# Runs the tests in unkernel (Linux 7.3, Landlock ABI 11, as wasm on Node
# >= 24.20) where the host kernel is older, e.g. CI. Cross-compiled for its
# arm64 user space; the guest runs no Go toolchain.
UNKERNEL_VERSION = 0.3.0-261211-8c60aa6
GUEST = CGO_ENABLED=0 GOOS=linux GOARCH=arm64
test-guest:
	rm -rf .guest && mkdir -p .guest/bin
	$(GUEST) go test -c -o .guest/bin/detector.test .
	$(GUEST) GOBIN= go install github.com/zouuup/landrun/cmd/landrun@$(LANDRUN_VERSION)
	cp "$$(go env GOPATH)/bin/linux_arm64/landrun" .guest/bin/
	cp ci/guest-test.mjs .guest/
	cd .guest && npm install --no-save --ignore-scripts --no-audit --no-fund unkernel@$(UNKERNEL_VERSION)
	timeout 10m node .guest/guest-test.mjs .guest/bin

static:
	go vet ./...
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "error: run gofmt -w" >&2; exit 1; }

check: static test build

ci: static test-guest build

# deps-latest and modernize rewrite files; deps-check fails when they did.
# Run it locally and commit the result.
deps-latest:
	go get -u -t ./... && go get toolchain@latest && go mod tidy
	$(PINACT) run -u

modernize:
	go fix ./...

# Fails only on vulnerabilities reachable from our code.
vulncheck:
	$(GOVULNCHECK) ./...

deps-check: deps-latest modernize vulncheck
	@if [ -n "$$(git status --porcelain)" ]; then git status --short; git diff; \
	echo "error: fixers changed files; commit them" >&2; exit 1; fi

# Usage: make release-notes TAG=vX.Y.Z
release-notes:
	@test -n "$(TAG)" || { echo "usage: make release-notes TAG=vX.Y.Z" >&2; exit 1; }
	@f=release-notes/$(TAG).md; [ -s "$$f" ] || { echo "error: $$f missing" >&2; exit 1; }; \
	n=$$(wc -w < "$$f"); [ "$$n" -le $(NOTES_MAX_WORDS) ] || { \
	echo "error: $$f: $$n words > $(NOTES_MAX_WORDS). Rewrite caveman: fragments, no filler. Keep what changed, breaking, GO/CVE IDs." >&2; exit 1; }
