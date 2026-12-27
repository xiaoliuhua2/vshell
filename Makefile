.PHONY: build build-linux test clean

build:
	go build -o vshell-rebuild.exe ./cmd/vshell

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o vshell-rebuild ./cmd/vshell

test:
	go test ./...

clean:
	rm -f vshell-rebuild.exe vshell-rebuild
	rm -rf data download screenshot
