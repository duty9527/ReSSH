.PHONY: test build build-mac build-win package-mac package-mac-arm64 package-mac-amd64 package-mac-universal package-mac-all package-win-arm64 package-win-amd64 package-win-all package-all dev clean

TAGS := -tags=mygo_nowebview
APP_BRAND := ReSSH
VERSION ?= 0.1.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_TIME ?= $(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
VERSION_LDFLAGS := -X main.buildVersion=$(VERSION) -X main.buildCommit=$(COMMIT) -X main.buildTime=$(BUILD_TIME)

test:
	go test -race $(TAGS) ./...

build-mac:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(TAGS),no_gomux -trimpath -ldflags="-s -w $(VERSION_LDFLAGS)" -o bin/ressh-app ./cmd/ssh-continue
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w $(VERSION_LDFLAGS)" -o bin/ressh ./cmd/sshc

build-win:
	mkdir -p resources/windows-amd64/bin
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w $(VERSION_LDFLAGS)" -o resources/windows-amd64/bin/ressh.exe ./cmd/sshc
	GOFLAGS="$(TAGS)" MYGO_LDFLAGS="$(VERSION_LDFLAGS)" go tool mygo build -platform windows/amd64 -version "$(VERSION)" -skip-installer; status=$$?; rm -rf resources/windows-amd64; exit $$status
	mkdir -p bin
	cp "build/windows-amd64/ReSSH.exe" bin/ressh-app.exe
	cp "build/windows-amd64/bin/ressh.exe" bin/ressh.exe

build: build-mac build-win

package-mac-arm64:
	rm -rf build/darwin-arm64
	GOFLAGS="$(TAGS),no_gomux" MYGO_LDFLAGS="$(VERSION_LDFLAGS)" go tool mygo build -platform darwin/arm64 -version "$(VERSION)"
	mv "build/darwin-arm64/ressh-$(VERSION)-arm64.dmg" "build/darwin-arm64/$(APP_BRAND)-$(VERSION)-macOS-arm64.dmg"
	mv "build/darwin-arm64/ressh-$(VERSION)-arm64.pkg" "build/darwin-arm64/$(APP_BRAND)-$(VERSION)-macOS-arm64.pkg"

package-mac-amd64:
	rm -rf build/darwin-amd64
	GOFLAGS="$(TAGS),no_gomux" MYGO_LDFLAGS="$(VERSION_LDFLAGS)" go tool mygo build -platform darwin/amd64 -version "$(VERSION)"
	mv "build/darwin-amd64/ressh-$(VERSION)-amd64.dmg" "build/darwin-amd64/$(APP_BRAND)-$(VERSION)-macOS-amd64.dmg"
	mv "build/darwin-amd64/ressh-$(VERSION)-amd64.pkg" "build/darwin-amd64/$(APP_BRAND)-$(VERSION)-macOS-amd64.pkg"

package-mac: package-mac-arm64

package-mac-all: package-mac-arm64 package-mac-amd64

package-mac-universal:
	rm -rf build/darwin-universal
	GOFLAGS="$(TAGS),no_gomux" MYGO_LDFLAGS="$(VERSION_LDFLAGS)" go tool mygo build -platform darwin/universal -version "$(VERSION)"
	mv "build/darwin-universal/ressh-$(VERSION).dmg" "build/darwin-universal/$(APP_BRAND)-$(VERSION)-macOS-universal.dmg"
	mv "build/darwin-universal/ressh-$(VERSION).pkg" "build/darwin-universal/$(APP_BRAND)-$(VERSION)-macOS-universal.pkg"

package-win-arm64:
	rm -rf build/windows-arm64 resources/windows-arm64
	mkdir -p resources/windows-arm64/bin
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w $(VERSION_LDFLAGS)" -o resources/windows-arm64/bin/ressh.exe ./cmd/sshc
	GOFLAGS="$(TAGS)" MYGO_LDFLAGS="$(VERSION_LDFLAGS)" go tool mygo build -platform windows/arm64 -version "$(VERSION)"; status=$$?; rm -rf resources/windows-arm64; exit $$status
	mv "build/windows-arm64/ressh-setup-$(VERSION)-arm64.exe" "build/windows-arm64/$(APP_BRAND)-$(VERSION)-Windows-arm64-Setup.exe"

package-win-amd64:
	rm -rf build/windows-amd64 resources/windows-amd64
	mkdir -p resources/windows-amd64/bin
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w $(VERSION_LDFLAGS)" -o resources/windows-amd64/bin/ressh.exe ./cmd/sshc
	GOFLAGS="$(TAGS)" MYGO_LDFLAGS="$(VERSION_LDFLAGS)" go tool mygo build -platform windows/amd64 -version "$(VERSION)"; status=$$?; rm -rf resources/windows-amd64; exit $$status
	mv "build/windows-amd64/ressh-setup-$(VERSION)-amd64.exe" "build/windows-amd64/$(APP_BRAND)-$(VERSION)-Windows-amd64-Setup.exe"

package-win-all: package-win-arm64 package-win-amd64

package-all: package-mac-all package-win-all

dev:
	go tool mygo dev

clean:
	rm -rf bin build .mygo
