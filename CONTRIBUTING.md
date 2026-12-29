# Contributing

Rose Labs maintains this tool for its own use. You are welcome to fork it and change your copy under the terms of the licence.

Pull requests are not accepted and are closed without review.

Bug reports are welcome as issues. They are read; a fix is not promised.

## Local checks

| Command | Runs |
|---|---|
| `just audit` | OSV-Scanner 2.7.1 over `go.mod` (`osv-scanner scan source --recursive --config osv-scanner.toml .`); downloads the pinned release when it is not on the `PATH`; needs network access |
