.PHONY: build test

build:
	GOWORK=off go build -mod=readonly -o pingwaf-console.exe .

test:
	GOWORK=off go test -mod=readonly ./...
