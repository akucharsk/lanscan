PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
VERSION ?= 1.0.0
GO      ?= go

# Build as your user first (`make`), then `sudo make install`: install only
# copies the binary, so root never needs a Go toolchain.

lanscan: $(wildcard *.go) go.mod oui.txt.gz
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $@ .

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

clean:
	rm -f lanscan

.PHONY: build test oui install uninstall clean
