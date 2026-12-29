package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/urfave/cli/v3"
)

// -----------------------------------------------------------------------------
// Rotate — replace a CA and re-sign its certificates
// -----------------------------------------------------------------------------

// rotateCA keeps the current <ca>_ca keypair as <ca>_ca.prev, generates a new
// one, writes <ca>_ca.transition.pub (new key, then old) and re-signs with the
// new CA the latest certificate of each public key in the issuance log.
// It returns an error when the CA cannot be replaced or a re-signature fails.
func rotateCA(dir, ca string) error {
	var priv string
	switch ca {
	case "user":
		priv = filepath.Join(dir, userCAPrivName)
	case "host":
		priv = filepath.Join(dir, hostCAPrivName)
	default:
		return fmt.Errorf("ca must be 'user' or 'host', got %q", ca)
	}
	prev := priv + ".prev"
	if _, err := os.Stat(priv); err != nil {
		return fmt.Errorf("CA key not found at %s — run `sshca ca init` first", priv)
	}
	// os.Link fails when the target exists, so of two concurrent rotations
	// only one can save the current keypair, and a saved one is never replaced.
	if err := os.Link(priv, prev); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("%s exists: a rotation of the %s CA is in progress (see README, CA rotation)", prev, ca)
		}
		return err
	}
	if err := os.Link(priv+".pub", prev+".pub"); err != nil {
		os.Remove(prev)
		return err
	}
	os.Remove(priv)
	os.Remove(priv + ".pub")
	comment := fmt.Sprintf("sshca %s CA %s", ca, time.Now().UTC().Format("20060102"))
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-f", priv, "-N", "", "-C", comment, "-q").CombinedOutput(); err != nil {
		os.Remove(priv)
		os.Remove(priv + ".pub")
		os.Rename(prev, priv)
		os.Rename(prev+".pub", priv+".pub")
		return fmt.Errorf("ssh-keygen %s CA: %v\n%s", ca, err, out)
	}
	if err := os.Chmod(priv, 0o600); err != nil {
		return err
	}
	newPub, err := os.ReadFile(priv + ".pub")
	if err != nil {
		return err
	}
	oldPub, err := os.ReadFile(prev + ".pub")
	if err != nil {
		return err
	}
	transition := priv + ".transition.pub"
	if err := os.WriteFile(transition, append(newPub, oldPub...), 0o644); err != nil {
		return err
	}
	fmt.Printf("✓ %s CA rotated\n", ca)
	fmt.Printf("  new CA:     %s\n", priv)
	fmt.Printf("  old CA:     %s\n", prev)
	fmt.Printf("  transition: %s (trust this file on every machine until all certs are re-issued)\n\n", transition)

	data, err := os.ReadFile(filepath.Join(dir, issuanceLogName))
	if os.IsNotExist(err) {
		fmt.Println("(no issuance log — no certs to re-sign)")
		return nil
	}
	if err != nil {
		return err
	}
	latest := map[string]logEntry{}
	var pubkeys []string
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) != nil || e.CA != ca {
			continue
		}
		if _, seen := latest[e.Pubkey]; !seen {
			pubkeys = append(pubkeys, e.Pubkey)
		}
		latest[e.Pubkey] = e
	}

	prevFP, err := keyFingerprint(prev + ".pub")
	if err != nil {
		return err
	}
	krl := filepath.Join(dir, krlName)
	failed := 0
	for _, pub := range pubkeys {
		e := latest[pub]
		var valid, reason string
		if _, err := os.Stat(e.Pubkey); err != nil {
			reason = "public key file missing"
		} else if issuer, err := entryIssuer(e); err != nil {
			fmt.Printf("failed     %s: %v\n", e.Pubkey, err)
			failed++
			continue
		} else if issuer == "" {
			reason = "certificate file missing and signing CA not logged"
		} else if issuer != prevFP {
			reason = "signed by a CA other than " + prev
		} else if revoked, err := entryRevoked(krl, prev, e); err != nil {
			fmt.Printf("failed     %s: %v\n", e.Pubkey, err)
			failed++
			continue
		} else if revoked {
			reason = "revoked by " + krl
		} else {
			// Relative bounds are counted from here, so this runs just before signing.
			valid, reason = resignValidity(e, time.Now().UTC())
		}
		if reason != "" {
			fmt.Printf("skipped    %s: %s\n", e.Pubkey, reason)
			continue
		}
		certFile, err := signCert(dir, ca, e.Principals, valid, e.KeyID, e.Pubkey)
		if err != nil {
			fmt.Printf("failed     %s: %v\n", e.Pubkey, err)
			failed++
			continue
		}
		fmt.Printf("re-signed  %s (key-id %s, valid %s)\n", certFile, e.KeyID, valid)
	}
	if failed > 0 {
		return fmt.Errorf("%d re-signature(s) failed; the new CA and %s are in place", failed, transition)
	}
	return nil
}

// resignValidity returns the ssh-keygen -V value that gives a re-signed cert
// the start and expiry of the cert logged in e, or a reason not to re-sign it.
// ssh-keygen counts a relative bound from the time of signing, so a relative
// bound logged at the original issuance becomes signed seconds from now; an
// absolute or unbounded bound is reused as logged.
func resignValidity(e logEntry, now time.Time) (valid, skipReason string) {
	exp, has, err := parseExpiry(e.Valid, e.TS)
	if err != nil {
		return "", fmt.Sprintf("validity %q not understood: %v", e.Valid, err)
	}
	if has && exp.Sub(now) < time.Second {
		return "", "expired"
	}
	lower, upper, isRange := strings.Cut(e.Valid, ":")
	if !isRange {
		lower, upper = "", e.Valid
	}
	if has && strings.HasPrefix(upper, "+") {
		upper = fmt.Sprintf("+%ds", int64(exp.Sub(now)/time.Second))
	}
	if !isRange {
		return upper, ""
	}
	if strings.HasPrefix(lower, "+") || strings.HasPrefix(lower, "-") {
		d, err := parseSSHKeygenDuration(lower[1:])
		if err != nil {
			return "", fmt.Sprintf("validity %q not understood: %v", e.Valid, err)
		}
		ts, _ := time.Parse(time.RFC3339, e.TS)
		if lower[0] == '-' {
			d = -d
		}
		lower = fmt.Sprintf("%+ds", int64(ts.Add(d).Sub(now)/time.Second))
	}
	return lower + ":" + upper, ""
}

// keyFingerprint returns the SHA256 fingerprint of the public key at pubFile.
func keyFingerprint(pubFile string) (string, error) {
	out, err := exec.Command("ssh-keygen", "-E", "sha256", "-lf", pubFile).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ssh-keygen -lf %s: %v\n%s", pubFile, err, out)
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		return "", fmt.Errorf("ssh-keygen -lf %s: unexpected output %q", pubFile, out)
	}
	return fields[1], nil
}

// entryIssuer returns the SHA256 fingerprint of the CA that signed the
// certificate logged in e: read from the certificate file when it exists,
// else the logged ca_fingerprint, which is empty in older entries.
// A KRL entry by key ID applies to one CA, so revocation of e can only be
// checked with a probe signed by this CA.
func entryIssuer(e logEntry) (string, error) {
	if _, err := os.Stat(e.Cert); err != nil {
		return e.CAFingerprint, nil
	}
	out, err := exec.Command("ssh-keygen", "-E", "sha256", "-L", "-f", e.Cert).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ssh-keygen -L %s: %v\n%s", e.Cert, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "Signing CA:") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if strings.HasPrefix(f, "SHA256:") {
				return f, nil
			}
		}
	}
	return "", fmt.Errorf("no signing CA in %s", e.Cert)
}

// entryRevoked reports whether the KRL at krl revokes the certificate logged
// in e. When that certificate file is missing, it checks a certificate of the
// same public key, key ID and principals signed by the old CA at prevPriv.
func entryRevoked(krl, prevPriv string, e logEntry) (bool, error) {
	if _, err := os.Stat(krl); err != nil {
		return false, nil
	}
	if _, err := os.Stat(e.Cert); err == nil {
		return certRevoked(krl, e.Cert)
	}
	tmp, err := os.MkdirTemp("", "sshca-rotate-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	pubBytes, err := os.ReadFile(e.Pubkey)
	if err != nil {
		return false, err
	}
	probe := filepath.Join(tmp, "probe.pub")
	if err := os.WriteFile(probe, pubBytes, 0o600); err != nil {
		return false, err
	}
	args := []string{"-s", prevPriv, "-I", e.KeyID, "-n", e.Principals, "-V", "+1m"}
	if e.CA == "host" {
		args = append(args, "-h")
	}
	if out, err := exec.Command("ssh-keygen", append(args, probe)...).CombinedOutput(); err != nil {
		return false, fmt.Errorf("ssh-keygen probe cert: %v\n%s", err, out)
	}
	return certRevoked(krl, filepath.Join(tmp, "probe-cert.pub"))
}

// certRevoked reports whether the KRL at krl revokes certFile. A missing KRL
// revokes nothing.
func certRevoked(krl, certFile string) (bool, error) {
	if _, err := os.Stat(krl); err != nil {
		return false, nil
	}
	out, err := exec.Command("ssh-keygen", "-Q", "-f", krl, certFile).CombinedOutput()
	if err == nil {
		return false, nil
	}
	// ssh-keygen -Q exits 1 when a key is revoked and 255 on other errors.
	if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
		return true, nil
	}
	return false, fmt.Errorf("ssh-keygen -Q: %v\n%s", err, out)
}

func rotateCmd(_ context.Context, cmd *cli.Command) error {
	if err := rotateCA(caDirFromFlag(cmd), cmd.String("ca")); err != nil {
		return cli.Exit(err.Error(), 1)
	}
	fmt.Println()
	fmt.Println("Next: deliver the re-signed certs and follow the runbook in README.md, CA rotation.")
	return nil
}
