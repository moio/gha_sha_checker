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

## fmt: format source code and fail if any file needed reformatting
fmt:
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "error: the following files need gofmt:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi
	gofmt -w .

## tidy: tidy and verify go modules
tidy:
	go mod tidy

## vet: run go vet tool
vet:
	go vet

## check: all possible static checks
check: fmt tidy vet lint test build

## clean: remove build artifacts
clean:
	rm -f $(BINARY)

## help: show this help
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/## //' | column -t -s ':'
