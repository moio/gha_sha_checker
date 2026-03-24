.PHONY: all build test lint fmt check clean

BINARY := gha_sha_checker

all: check

## build: compile the binary
build:
	go build -o $(BINARY) .

## test: run all tests
test:
	go test ./...

## lint: run golangci-lint
lint:
	golangci-lint run ./...

## fmt: format source code and check for diffs
fmt:
	gofmt -w .
	@test -z "$$(git diff --name-only 2>/dev/null)" || \
		(echo "error: gofmt produced changes; commit them first" && exit 1)

## vet: run go vet tool
vet:
	go vet

## check: all possible static checks
check: fmt vet lint test build

## clean: remove build artifacts
clean:
	rm -f $(BINARY)

## help: show this help
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //' | column -t -s ':'
