ARCH ?= $(shell go env GOARCH)
CA ?= /etc/ssl/cert.pem
IMAGE ?= oidc-bridge:local
.PHONY: test image
test:
	go mod verify
	go vet ./...
	go test -race ./...
image: test
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -trimpath -buildvcs=false -o dist/bridge .
	cp $(CA) dist/roots.pem
	docker build --platform linux/$(ARCH) -t $(IMAGE) .
