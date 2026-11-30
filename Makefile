PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
VERSION ?= $(or $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//'),dev)
GO      ?= go
LDFLAGS := -s -w -X main.version=$(VERSION)

# Architectures for release archives (arm is built as ARMv7).
DIST_ARCHES ?= amd64 arm64 arm

# Build as your user first (`make`), then `sudo make install`: install only
# copies the binary, so root never needs a Go toolchain.

lanscan: $(wildcard *.go) go.mod oui.txt.gz
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $@ .

build: lanscan

test:
	$(GO) vet ./...
	$(GO) test ./...

# Refresh the embedded MAC-vendor table from the IEEE registry.
oui:
	$(GO) generate ./...

# CAP_NET_RAW lets lanscan send ARP requests without sudo, the way ping is
# installed on most distributions. Remove it with: sudo setcap -r $(BINDIR)/lanscan
install: lanscan
	install -D -m 0755 lanscan $(DESTDIR)$(BINDIR)/lanscan
	setcap cap_net_raw+ep $(DESTDIR)$(BINDIR)/lanscan || \
		echo "warning: setcap failed; lanscan will need root for ARP scanning" >&2

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/lanscan

# Release archives and checksums in dist/.
dist:
	rm -rf dist && mkdir dist
	set -e; for arch in $(DIST_ARCHES); do \
		name=lanscan_linux_$$arch; [ $$arch = arm ] && name=$${name}v7; \
		mkdir dist/$$name; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch GOARM=7 \
			$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o dist/$$name/lanscan .; \
		cp README.md LICENSE dist/$$name/; \
		tar -C dist/$$name --owner=0 --group=0 --numeric-owner -czf dist/$$name.tar.gz lanscan README.md LICENSE; \
		rm -r dist/$$name; \
	done
	cd dist && sha256sum *.tar.gz > SHA256SUMS

clean:
	rm -rf lanscan dist

.PHONY: build test oui install uninstall dist clean
