package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/urfave/cli/v3"
)

// -----------------------------------------------------------------------------
// CA artifact paths
// -----------------------------------------------------------------------------

const (
	defaultCADir    = "ca"
	userCAPrivName  = "user_ca"
	userCAPubName   = "user_ca.pub"
	hostCAPrivName  = "host_ca"
	hostCAPubName   = "host_ca.pub"
	issuanceLogName = "issuance-log.jsonl"
	krlName         = "revoked_keys.krl"
)

func caDir() string {
	if d := os.Getenv("SSHCA_CA_DIR"); d != "" {
		return d
	}
	return defaultCADir
}

func caDirFromFlag(cmd *cli.Command) string {
	if d := cmd.String("dir"); d != "" {
		return d
	}
	return caDir()
}

// -----------------------------------------------------------------------------
// CA — init + show
// -----------------------------------------------------------------------------

func caInitCmd(_ context.Context, cmd *cli.Command) error {
	dir := caDirFromFlag(cmd)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return cli.Exit(err.Error(), 1)
	}
	for _, c := range []struct {
		name, priv, comment string
	}{
		{"user CA", filepath.Join(dir, userCAPrivName), "sshca user CA " + time.Now().Format("20060102")},
		{"host CA", filepath.Join(dir, hostCAPrivName), "sshca host CA " + time.Now().Format("20060102")},
	} {
		if _, err := os.Stat(c.priv); err == nil {
			return cli.Exit(fmt.Sprintf("%s already exists at %s — refusing to overwrite", c.name, c.priv), 1)
		}
		out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-f", c.priv, "-N", "", "-C", c.comment, "-q").CombinedOutput()
		if err != nil {
			return cli.Exit(fmt.Sprintf("ssh-keygen %s: %v\n%s", c.name, err, out), 1)
		}
		if err := os.Chmod(c.priv, 0o600); err != nil {
			return cli.Exit(err.Error(), 1)
		}
		fmt.Printf("Generated %s at %s\n", c.name, c.priv)
	}
	fmt.Println()
	return caShowCmd(context.Background(), cmd)
}

func caShowCmd(_ context.Context, cmd *cli.Command) error {
	dir := caDirFromFlag(cmd)
	for _, c := range []struct{ name, pub string }{
		{"user CA", filepath.Join(dir, userCAPubName)},
		{"host CA", filepath.Join(dir, hostCAPubName)},
	} {
		pubBytes, err := os.ReadFile(c.pub)
		if err != nil {
			fmt.Printf("%-8s  (missing at %s — run `sshca ca init`)\n", c.name, c.pub)
			continue
		}
		fpOut, _ := exec.Command("ssh-keygen", "-lf", c.pub).CombinedOutput()
		fmt.Printf("%-8s  %s", c.name, string(pubBytes))
		fmt.Printf("          %s", string(fpOut))
	}
	return nil
}
