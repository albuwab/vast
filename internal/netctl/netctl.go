// Package netctl drives the Linux network stack with iproute2 and nftables.
package netctl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"vast/internal/server"
)

// Runner runs a command, feeding it stdin, and returns combined output.
type Runner interface {
	Run(stdin string, name string, args ...string) ([]byte, error)
}

// Exec is the real Runner.
type Exec struct{}

func (Exec) Run(stdin, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// Link manages one network interface.
type Link struct {
	R    Runner
	Name string
}

// CreateWireGuard creates a kernel WireGuard link.
func (l Link) CreateWireGuard() error {
	_, err := l.R.Run("", "ip", "link", "add", "dev", l.Name, "type", "wireguard")
	return err
}

// Delete removes the link.
func (l Link) Delete() error {
	_, err := l.R.Run("", "ip", "link", "del", "dev", l.Name)
	return err
}

// Up sets the MTU and brings the link up.
func (l Link) Up(mtu int) error {
	_, err := l.R.Run("", "ip", "link", "set", "dev", l.Name, "mtu", fmt.Sprint(mtu), "up")
	return err
}

// AddPrefix assigns an address with its prefix length (which also installs
// the connected route).
func (l Link) AddPrefix(p netip.Prefix) error {
	_, err := l.R.Run("", "ip", "-6", "addr", "replace", p.String(), "dev", l.Name, "nodad")
	return err
}

// Underlay implements server.Network: it adds derived addresses to the
// uplink and keeps the nftables gate in sync with them.
type Underlay struct {
	R        Runner
	Iface    string
	Port     int
	Firewall bool
	// SeenTimeout is how long the gate remembers a (dst, src) flow.
	SeenTimeout time.Duration
}

var _ server.Network = (*Underlay)(nil)

const table = "vast"

// AddAddress adds a /128 to the uplink. DAD is skipped: the address is
// derived from a secret, so a collision is not a practical concern and the
// address has to be usable immediately.
func (u *Underlay) AddAddress(a netip.Addr) error {
	out, err := u.R.Run("", "ip", "-6", "addr", "add", a.String()+"/128", "dev", u.Iface, "nodad")
	if err != nil && strings.Contains(string(out), "File exists") {
		return nil
	}
	return err
}

// DelAddress removes a /128 from the uplink.
func (u *Underlay) DelAddress(a netip.Addr) error {
	out, err := u.R.Run("", "ip", "-6", "addr", "del", a.String()+"/128", "dev", u.Iface)
	if err != nil && strings.Contains(string(out), "Cannot assign requested address") {
		return nil
	}
	return err
}

// Ruleset is the gate. WireGuard listens on every address, so without it
// the rotating addresses would hide nothing: the server's static address
// would still answer. The gate:
//   - drops WireGuard-port traffic over IPv4 entirely;
//   - drops IPv6 WireGuard-port traffic not sent to a live derived address;
//   - records (derived destination, source) for accepted traffic, which is
//     how the server learns which address a session is using.
func (u *Underlay) Ruleset() string {
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	counter gate_drops { }
	set endpoints { type ipv6_addr; }
	set seen { type ipv6_addr . ipv6_addr; flags dynamic,timeout; timeout %[3]ds; size 65535; }
	chain input {
		type filter hook input priority -10; policy accept;
		meta nfproto ipv4 udp dport %[2]d counter name "gate_drops" drop
		udp dport %[2]d ip6 daddr != @endpoints counter name "gate_drops" drop
		udp dport %[2]d update @seen { ip6 daddr . ip6 saddr }
	}
}
`, table, u.Port, int(u.SeenTimeout.Seconds()))
}

// InstallGate loads the ruleset, replacing any previous copy.
func (u *Underlay) InstallGate() error {
	if !u.Firewall {
		return nil
	}
	_, err := u.R.Run(u.Ruleset(), "nft", "-f", "-")
	return err
}

// RemoveGate deletes the table.
func (u *Underlay) RemoveGate() error {
	if !u.Firewall {
		return nil
	}
	_, err := u.R.Run("", "nft", "delete", "table", "inet", table)
	return err
}

// SetGate atomically replaces the allowed destination set.
func (u *Underlay) SetGate(addrs []netip.Addr) error {
	if !u.Firewall {
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "flush set inet %s endpoints\n", table)
	if len(addrs) > 0 {
		parts := make([]string, len(addrs))
		for i, a := range addrs {
			parts[i] = a.String()
		}
		fmt.Fprintf(&b, "add element inet %s endpoints { %s }\n", table, strings.Join(parts, ", "))
	}
	_, err := u.R.Run(b.String(), "nft", "-f", "-")
	return err
}

// Flows reads the gate's recent (dst, src) pairs. It returns nil, nil
// when the gate is off.
func (u *Underlay) Flows() ([]server.Flow, error) {
	if !u.Firewall {
		return nil, nil
	}
	out, err := u.R.Run("", "nft", "-j", "list", "set", "inet", table, "seen")
	if err != nil {
		return nil, err
	}
	return ParseFlows(out)
}

// Drops returns the number of packets the gate has dropped.
func (u *Underlay) Drops() (uint64, error) {
	if !u.Firewall {
		return 0, nil
	}
	out, err := u.R.Run("", "nft", "-j", "list", "counter", "inet", table, "gate_drops")
	if err != nil {
		return 0, err
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return 0, err
	}
	for _, o := range doc.Nftables {
		if o.Counter != nil {
			return o.Counter.Packets, nil
		}
	}
	return 0, fmt.Errorf("counter not found in nft output")
}

// ParseFlows decodes `nft -j list set` output for the seen set. Elements
// come either bare ({"concat": [...]}) or wrapped with timeout metadata
// ({"elem": {"val": {"concat": [...]}, ...}}).
func ParseFlows(out []byte) ([]server.Flow, error) {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("parse nft output: %w", err)
	}
	type concat struct {
		Concat []string `json:"concat"`
	}
	flows := []server.Flow{}
	for _, o := range doc.Nftables {
		if o.Set == nil {
			continue
		}
		for _, raw := range o.Set.Elem {
			var e struct {
				concat
				Elem *struct {
					Val concat `json:"val"`
				} `json:"elem"`
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				return nil, fmt.Errorf("parse set element %s: %w", raw, err)
			}
			pair := e.Concat
			if e.Elem != nil {
				pair = e.Elem.Val.Concat
			}
			if len(pair) != 2 {
				continue
			}
			dst, err1 := netip.ParseAddr(pair[0])
			src, err2 := netip.ParseAddr(pair[1])
			if err1 != nil || err2 != nil {
				continue
			}
			flows = append(flows, server.Flow{Dst: dst, Src: src})
		}
	}
	return flows, nil
}
