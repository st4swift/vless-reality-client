BINARY := vless-mac
BIN_DIR := bin
INSTALL_DIR ?= $(HOME)/.local/bin
LDFLAGS := -s -w

.PHONY: all build build-arm64 build-amd64 install uninstall deps clean

all: build

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) .

build-arm64:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) .

build-amd64:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY)-amd64 .

install: build
	@mkdir -p "$(INSTALL_DIR)"
	install -m 0755 "$(BIN_DIR)/$(BINARY)" "$(INSTALL_DIR)/$(BINARY)"
	@echo "Installed $(INSTALL_DIR)/$(BINARY)"

uninstall:
	rm -f "$(INSTALL_DIR)/$(BINARY)"

deps:
	go mod tidy

clean:
	rm -rf $(BIN_DIR)
