APP_NAME     := zt-rdp
DEV_BASTION  := zt-rdp-dev-bastion
CMD_PATH     := ./cmd/zt-rdp
BASTION_PATH := ./cmd/zt-rdp-dev-bastion
BIN_DIR      := ./bin

VERSION      ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0")
LDFLAGS      := -s -w -X main.version=$(VERSION)

TARGET_GOOS   ?= windows
TARGET_GOARCH ?= amd64
CGO_ENABLED   ?= 0
MIN_COVERAGE  ?= 70

.PHONY: all build build-local test cover lint clean

all: test lint build

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=$(CGO_ENABLED) GOOS=$(TARGET_GOOS) GOARCH=$(TARGET_GOARCH) go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(APP_NAME).exe $(CMD_PATH)

build-local:
	@mkdir -p $(BIN_DIR)
	go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(APP_NAME) $(CMD_PATH)
	go build -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$(DEV_BASTION) $(BASTION_PATH)

test:
	go test -race -v ./...

cover:
	@PROFILE=$$(mktemp); \
	trap 'rm -f "$$PROFILE"' EXIT; \
	go test -race -coverprofile="$$PROFILE" ./... && \
	go tool cover -func="$$PROFILE" | tee /dev/stderr | awk -v min="$(MIN_COVERAGE)" '/^total:/ { pct = $$NF; sub(/%/, "", pct); if (pct + 0 < min + 0) { printf "FAIL: total coverage %.1f%% is below minimum %s%%\n", pct, min; exit 1 } printf "OK: total coverage %.1f%% meets minimum %s%%\n", pct, min }'

lint:
	go vet ./...
	CGO_ENABLED=$(CGO_ENABLED) GOOS=$(TARGET_GOOS) GOARCH=$(TARGET_GOARCH) go vet ./...

clean:
	rm -rf $(BIN_DIR)
