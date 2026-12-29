// Package enforcer applies a rendered ruleset. The production implementation uses nftables over its netlink CLI;
// tests and dry-run commands use fakes. Keeping it behind an interface lets the transaction manager be tested
// without CAP_NET_ADMIN and lets the edge host replace nft with an XDP-first enforcer later.
package enforcer

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Enforcer interface {
	Validate(ctx context.Context, ruleset string) error
	Apply(ctx context.Context, ruleset string) error
	Status(ctx context.Context) (string, error)
	Ban(ctx context.Context, ip string, ttl time.Duration) error
	Unban(ctx context.Context, ip string) error
}

// Nftables applies a ruleset atomically with `nft -f`; it always validates with `nft -c -f` first.
type Nftables struct {
	Binary string
	DryRun bool
	// XDP is optional: when set, bans are written to the kernel XDP map as well as the nftables set.
	XDP *XDP
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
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

func (n Nftables) banFile(ip string, ttl *time.Duration) (string, error) {
	target := strings.TrimSpace(ip)
	setName := ""
	if parsed := net.ParseIP(target); parsed != nil {
		setName = "banned_v4"
		if parsed.To4() == nil {
			setName = "banned_v6"
		}
		target = parsed.String()
	} else if _, network, err := net.ParseCIDR(target); err == nil {
		setName = "banned_v4"
		if network.IP.To4() == nil {
			setName = "banned_v6"
		}
		target = network.String()
	} else {
		return "", fmt.Errorf("invalid IP or CIDR: %q", ip)
	}
	if ttl == nil {
		return fmt.Sprintf("delete element inet nginxions_l4 %s { %s }\n", setName, target), nil
	}
	seconds := int(ttl.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("add element inet nginxions_l4 %s { %s timeout %ds }\n", setName, target, seconds), nil
}

// Ban adds an IP to the nginxions_l4 banned set with the TTL from the state manager. The same rule is emitted
// in both the nftables set and later the XDP ban map.
func (n Nftables) Ban(ctx context.Context, ip string, ttl time.Duration) error {
	rule, err := n.banFile(ip, &ttl)
	if err != nil {
		return err
	}
	if err := n.Validate(ctx, rule); err != nil {
		return err
	}
	if n.DryRun {
		return nil
	}
	path, err := n.writeTemp(rule)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	if out, err := exec.CommandContext(ctx, n.bin(), "-f", path).CombinedOutput(); err != nil {
		return fmt.Errorf("nft ban failed: %w: %s", err, string(out))
	}
	if n.XDP != nil {
		if err := n.XDP.Ban(ctx, ip, ttl); err != nil {
			return err
		}
	}
	return nil
}

func (n Nftables) Unban(ctx context.Context, ip string) error {
	rule, err := n.banFile(ip, nil)
	if err != nil {
		return err
	}
	if n.DryRun {
		return nil
	}
	path, err := n.writeTemp(rule)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	if out, err := exec.CommandContext(ctx, n.bin(), "-f", path).CombinedOutput(); err != nil {
		return fmt.Errorf("nft unban failed: %w: %s", err, string(out))
	}
	if n.XDP != nil {
		if err := n.XDP.Unban(ctx, ip); err != nil {
			return err
		}
	}
	return nil
}
