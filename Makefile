.PHONY: test build build-mac build-win build-cli dev clean

TAGS := -tags=mygo_nowebview

test:
	go test -race ./...

build-mac:
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(TAGS) -o bin/ssh-continue ./cmd/ssh-continue
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o bin/sshc ./cmd/sshc

build-win:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $(TAGS) -ldflags="-H=windowsgui" -o bin/ssh-continue.exe ./cmd/ssh-continue
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o bin/sshc.exe ./cmd/sshc

build: build-mac build-win

dev:
	go tool mygo dev

clean:
	rm -rf bin build .mygo
