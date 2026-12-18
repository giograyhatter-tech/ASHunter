VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/giograyhatter-tech/ASHunter/internal/config.Version=$(VERSION:v%=%)

.PHONY: build test vet fmt install uninstall clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/ashunter ./cmd/ashunter

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

install: build
	install -m 0755 bin/ashunter /usr/local/bin/ashunter
	[ -e /usr/bin/ashunter ] && [ ! -L /usr/bin/ashunter ] || ln -sfn /usr/local/bin/ashunter /usr/bin/ashunter
	install -m 0644 deploy/ashunter.service /etc/systemd/system/ashunter.service
	install -d -m 0755 /usr/share/ASHunter
	systemctl daemon-reload
	systemctl enable --now ashunter

uninstall:
	./uninstall.sh

clean:
	rm -rf bin dist build
