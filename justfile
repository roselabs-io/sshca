# Reports known vulnerabilities reachable from the module's code.
audit:
    go install golang.org/x/vuln/cmd/govulncheck@latest
    "$(go env GOPATH)/bin/govulncheck" ./...

test:
    go test ./...

gate:
    test -z "$(gofmt -l .)"
    go vet ./...
    go test ./...

fix:
    gofmt -w .

ff:
    git diff --quiet && git diff --cached --quiet
    git switch main
    git pull --ff-only origin main

# sshca has no local stack.
up:
    @echo "sshca has no local stack"

down:
    @echo "sshca has no local stack"

logs:
    @echo "sshca has no local stack"
