.PHONY: build test lint clean release completions

BINARY := thresher
BUILD_DIR := bin
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

build:
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) ./cmd/thresher

test:
	go test ./...

lint:
	go vet ./...

clean:
	rm -rf $(BUILD_DIR)

release: clean
	GOOS=linux GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-linux-amd64 ./cmd/thresher
	GOOS=darwin GOARCH=amd64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-darwin-amd64 ./cmd/thresher
	GOOS=darwin GOARCH=arm64 go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY)-darwin-arm64 ./cmd/thresher

completions: build
	$(BUILD_DIR)/$(BINARY) completion bash > $(BUILD_DIR)/$(BINARY).bash
	$(BUILD_DIR)/$(BINARY) completion zsh > $(BUILD_DIR)/$(BINARY).zsh
	$(BUILD_DIR)/$(BINARY) completion fish > $(BUILD_DIR)/$(BINARY).fish
