GO ?= go
PREFIX ?= /usr/local
DESTDIR ?=
BINARY := virtualization-fingerprint

.PHONY: all build test vet check install clean

all: build

build:
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -o $(BINARY) .

test:
	$(GO) test -v -timeout 60s ./...

vet:
	$(GO) vet ./...

check: test vet

install: build
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 $(BINARY) "$(DESTDIR)$(PREFIX)/bin/$(BINARY)"

clean:
	rm -f $(BINARY)
