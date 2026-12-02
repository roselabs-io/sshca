# Reports known vulnerabilities reachable from the module's code.
audit:
    go install golang.org/x/vuln/cmd/govulncheck@latest
    "$(go env GOPATH)/bin/govulncheck" ./...
