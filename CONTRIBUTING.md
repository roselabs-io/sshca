# Contributing

Rose Labs maintains this tool for its own use. You are welcome to fork it and change your copy under the terms of the licence.

Pull requests are not accepted and are closed without review.

Bug reports are welcome as issues. They are read; a fix is not promised.

## Local checks

| Command | Runs |
|---|---|
| `just audit` | `govulncheck ./...`, installed with `go install golang.org/x/vuln/cmd/govulncheck@latest`; needs network access |
