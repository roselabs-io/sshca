// sshca — SSH-only certificate authority and management CLI.
//
// Single binary, one dependency, JSONL audit by default.
// Bus-factor-zero design: operable without tribal knowledge.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/urfave/cli/v3"
)

// version is the sshca tool version. Defaults to "0.1.0-dev" during
// local development; release builds override via:
//
//	go build -ldflags "-X main.version=<tag>"
//
// See .github/workflows/release.yml.
var version = "0.1.0-dev"

// -----------------------------------------------------------------------------
// main — wire up commands
// -----------------------------------------------------------------------------

func main() {
	dirFlag := &cli.StringFlag{Name: "dir", Usage: "use a CA directory other than ./ca; takes precedence over $SSHCA_CA_DIR"}

	app := &cli.Command{
		Name:    "sshca",
		Usage:   "SSH-only certificate authority and management CLI — bus-factor-zero by design",
		Version: version,
		Commands: []*cli.Command{
			{
				Name:  "ca",
				Usage: "manage the local CA (thin wrapper around ssh-keygen -s)",
				Commands: []*cli.Command{
					{
						Name:   "init",
						Usage:  "generate user_ca + host_ca keypairs (refuses to overwrite existing)",
						Flags:  []cli.Flag{dirFlag},
						Action: caInitCmd,
					},
					{
						Name:   "show",
						Usage:  "print CA pubkeys + fingerprints",
						Flags:  []cli.Flag{dirFlag},
						Action: caShowCmd,
					},
				},
			},
			{
				Name:  "cert",
				Usage: "sign, list, inspect, renew, revoke certificates",
				Commands: []*cli.Command{
					{
						Name:      "sign",
						Usage:     "sign a pubkey into a cert using the local CA",
						ArgsUsage: "<pubkey-file>",
						Flags: []cli.Flag{
							&cli.StringFlag{Name: "ca", Usage: "user|host: user signs a client key for login, host signs a server host key", Required: true},
							&cli.StringFlag{Name: "principal", Usage: "usernames (user CA) or hostnames (host CA) the cert is valid for, comma-separated", Required: true},
							&cli.StringFlag{Name: "valid", Usage: "set a validity other than '+8h', as ssh-keygen -V accepts it (e.g. '+52w', '20260601:20260701')"},
							&cli.StringFlag{Name: "key-id", Usage: "identifier written into the cert, the issuance log and sshd's auth log; used later to find or revoke the cert", Required: true},
							dirFlag,
						},
						Action: certSignCmd,
					},
					{
						Name:  "list",
						Usage: "tail the issuance log (raw JSONL by default; --principal / --expiring / --expired switch to a table)",
						Flags: []cli.Flag{
							&cli.StringFlag{Name: "principal", Usage: "show only certs issued to this principal, as a table"},
							&cli.StringFlag{Name: "expiring", Usage: "show certs that expire within DURATION (e.g. 24h, 7d, 4w), to find certs due for renewal"},
							&cli.BoolFlag{Name: "expired", Usage: "show certs that have already expired; combines with --expiring"},
							dirFlag,
						},
						Action: certListCmd,
					},
					{
						Name:      "inspect",
						Usage:     "show the contents of a cert file (wraps `ssh-keygen -L`)",
						ArgsUsage: "<cert-file>",
						Action:    certInspectCmd,
					},
					{
						Name:  "renew",
						Usage: "re-sign a pubkey with a fresh cert (principal inferred from existing cert)",
						Flags: []cli.Flag{
							&cli.StringFlag{Name: "pubkey-file", Usage: "public key to re-sign; its existing <name>-cert.pub is overwritten", Required: true},
							&cli.StringFlag{Name: "ca", Usage: "set to host when renewing a host cert; default user"},
							&cli.StringFlag{Name: "principal", Usage: "set principals when changing them or when no <name>-cert.pub exists to read them from, comma-separated"},
							&cli.StringFlag{Name: "valid", Usage: "set a validity other than '+8h', as ssh-keygen -V accepts it (e.g. '+52w')"},
							&cli.StringFlag{Name: "name", Usage: "key-id prefix, followed by a UTC timestamp; default the pubkey file name without .pub"},
							&cli.StringFlag{Name: "ship", Usage: "copy the new cert with scp to this destination (e.g. 'user@host:/path'); omit to leave it local"},
							dirFlag,
						},
						Action: certRenewCmd,
					},
					{
						Name:  "revoke",
						Usage: "add a revocation entry to the KRL (by --key-id, --serial, or --pubkey-file)",
						Flags: []cli.Flag{
							&cli.StringFlag{Name: "ca", Usage: "the CA that signed the cert being revoked: user|host", Required: true},
							&cli.StringFlag{Name: "key-id", Usage: "revoke every cert carrying this key-id, as recorded in the issuance log"},
							&cli.IntFlag{Name: "serial", Usage: "revoke by serial number, shown by cert inspect; certs from cert sign have serial 0, which this flag cannot revoke"},
							&cli.StringFlag{Name: "pubkey-file", Usage: "revoke a plain public key by file path; when set, --key-id and --serial are ignored"},
							&cli.StringFlag{Name: "ship", Usage: "copy the updated KRL with scp to this destination (e.g. 'user@host:/etc/ssh/revoked_keys.krl'); omit to leave it local"},
							dirFlag,
						},
						Action: certRevokeCmd,
					},
					{
						Name:   "krl",
						Usage:  "show local KRL metadata",
						Flags:  []cli.Flag{dirFlag},
						Action: certKrlCmd,
					},
				},
			},
			{
				Name:  "rotate",
				Usage: "replace the user or host CA, keep the old one as <ca>_ca.prev, write <ca>_ca.transition.pub and re-sign the CA's certs from the issuance log",
				Flags: []cli.Flag{
					&cli.StringFlag{Name: "ca", Usage: "the CA to replace: user|host", Required: true},
					dirFlag,
				},
				Action: rotateCmd,
			},
		},
	}
	if err := app.Run(context.Background(), os.Args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
