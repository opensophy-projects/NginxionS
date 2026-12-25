// Package enforcer applies a rendered ruleset. The production implementation uses nftables over its netlink CLI;
// tests and dry-run commands use fakes. Keeping it behind an interface lets the transaction manager be tested
// without CAP_NET_ADMIN and lets the edge host replace nft with an XDP-first enforcer later.
package enforcer

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

type Enforcer interface {
	Validate(ctx context.Context, ruleset string) error
	Apply(ctx context.Context, ruleset string) error
	Status(ctx context.Context) (string, error)
}

// Nftables applies a ruleset atomically with `nft -f`; it always validates with `nft -c -f` first.
type Nftables struct {
	Binary string
	DryRun bool
}

func (n Nftables) bin() string {
	if n.Binary != "" {
		return n.Binary
	}
	return "nft"
}

func (n Nftables) writeTemp(ruleset string) (string, error) {
	f, err := os.CreateTemp("", "nginxions-edge-*.nft")
	if err != nil {
		return "", fmt.Errorf("create ruleset file: %w", err)
	}
	name := f.Name()
	if _, err := f.WriteString(ruleset); err != nil {
		f.Close()
		os.Remove(name)
		return "", fmt.Errorf("write ruleset file: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

func (n Nftables) Validate(ctx context.Context, ruleset string) error {
	path, err := n.writeTemp(ruleset)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	out, err := exec.CommandContext(ctx, n.bin(), "-c", "-f", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft validation failed: %w: %s", err, string(out))
	}
	return nil
}

func (n Nftables) Apply(ctx context.Context, ruleset string) error {
	if err := n.Validate(ctx, ruleset); err != nil {
		return err
	}
	if n.DryRun {
		return nil
	}
	path, err := n.writeTemp(ruleset)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	out, err := exec.CommandContext(ctx, n.bin(), "-f", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, string(out))
	}
	return nil
}

func (n Nftables) Status(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, n.bin(), "list", "tables").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("nft status failed: %w: %s", err, string(out))
	}
	return string(out), nil
}
