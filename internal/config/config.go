// Package config loads and validates vast server and client configuration.
package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"vast/internal/totp"
)

// Duration is a time.Duration that reads and writes as "30s", "3m", etc.
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Secret is a shared TOTP secret, hex-encoded in JSON.
type Secret []byte

func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(s)) }

func (s *Secret) UnmarshalJSON(b []byte) error {
	var h string
	if err := json.Unmarshal(b, &h); err != nil {
		return err
	}
	v, err := hex.DecodeString(h)
	if err != nil {
		return fmt.Errorf("secret must be hex: %w", err)
	}
	*s = v
	return nil
}

// Key is a WireGuard key, base64-encoded in JSON.
type Key struct{ wgtypes.Key }

func (k Key) MarshalJSON() ([]byte, error) { return json.Marshal(k.String()) }

func (k *Key) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := wgtypes.ParseKey(s)
	if err != nil {
		return err
	}
	k.Key = v
	return nil
}

// Rotation holds the parameters both ends have to agree on.
type Rotation struct {
	// EndpointPrefix is the underlay prefix the server's rotating
	// addresses are drawn from, for example the /64 on its uplink.
	EndpointPrefix netip.Prefix `json:"endpoint_prefix"`
	// TimeStep is how long each derived address is current. Default 30s.
	TimeStep Duration `json:"time_step"`
}

// Common holds settings shared by both roles.
type Common struct {
	// Interface is the WireGuard interface name. Default "wg0".
	Interface string `json:"interface"`
	// Mode is "kernel", "userspace" (embedded wireguard-go) or "auto".
	Mode       string `json:"mode"`
	PrivateKey Key    `json:"private_key"`
	// TunnelAddress is this node's address inside the tunnel, with prefix.
	TunnelAddress netip.Prefix `json:"tunnel_address"`
	MTU           int          `json:"mtu"`
	// SessionTimeout is how long after the last handshake a session counts
	// as live. Default 180s, WireGuard's REJECT_AFTER_TIME.
	SessionTimeout Duration `json:"session_timeout"`
	// Tick is how often the control loop runs. Default 2s.
	Tick Duration `json:"tick"`
	// StateFile is where the daemon writes its current state as JSON.
	StateFile string `json:"state_file"`
}

// ServerPeer is one tenant.
type ServerPeer struct {
	Name       string         `json:"name"`
	PublicKey  Key            `json:"public_key"`
	Secret     Secret         `json:"secret"`
	AllowedIPs []netip.Prefix `json:"allowed_ips"`
}

// Server is the server configuration file.
type Server struct {
	Common
	Rotation
	ListenPort int `json:"listen_port"`
	// UnderlayInterface is the uplink the rotating addresses are added to.
	UnderlayInterface string `json:"underlay_interface"`
	// Skew is how many steps either side of "now" stay open, to absorb
	// clock drift. Default 1.
	Skew int `json:"skew"`
	// Firewall turns on the nftables gate that drops WireGuard traffic
	// not addressed to a live derived address. Default true.
	Firewall *bool        `json:"firewall,omitempty"`
	Peers    []ServerPeer `json:"peers"`
}

// Client is the client configuration file.
type Client struct {
	Common
	Rotation
	ServerPublicKey Key            `json:"server_public_key"`
	ServerPort      int            `json:"server_port"`
	Secret          Secret         `json:"secret"`
	AllowedIPs      []netip.Prefix `json:"allowed_ips"`
	Keepalive       Duration       `json:"persistent_keepalive"`
	// EndpointOverride pins the endpoint to a fixed address and turns
	// rotation off. It exists to test the gate; never set it in production.
	EndpointOverride string `json:"endpoint_override,omitempty"`
}

// FirewallEnabled reports whether the nftables gate is on.
func (s *Server) FirewallEnabled() bool { return s.Firewall == nil || *s.Firewall }

func (c *Common) defaults(state string) {
	if c.Interface == "" {
		c.Interface = "wg0"
	}
	if c.Mode == "" {
		c.Mode = "auto"
	}
	if c.MTU == 0 {
		c.MTU = 1420
	}
	if c.SessionTimeout.Duration == 0 {
		c.SessionTimeout.Duration = 180 * time.Second
	}
	if c.Tick.Duration == 0 {
		c.Tick.Duration = 2 * time.Second
	}
	if c.StateFile == "" {
		c.StateFile = state
	}
}

func (r *Rotation) defaults() {
	if r.TimeStep.Duration == 0 {
		r.TimeStep.Duration = 30 * time.Second
	}
}

func (c *Common) validate() error {
	switch c.Mode {
	case "auto", "kernel", "userspace":
	default:
		return fmt.Errorf("mode %q: want auto, kernel or userspace", c.Mode)
	}
	if c.PrivateKey.Key == (wgtypes.Key{}) {
		return errors.New("private_key is required")
	}
	if !c.TunnelAddress.IsValid() {
		return errors.New("tunnel_address is required")
	}
	if c.Tick.Duration <= 0 || c.SessionTimeout.Duration <= c.Tick.Duration {
		return errors.New("session_timeout must be longer than tick")
	}
	return nil
}

func (r *Rotation) validate(secret []byte) error {
	if !r.EndpointPrefix.IsValid() {
		return errors.New("endpoint_prefix is required")
	}
	_, err := totp.New(r.EndpointPrefix, secret, r.TimeStep.Duration)
	return err
}

// LoadServer reads, defaults and validates a server config file.
func LoadServer(path string) (*Server, error) {
	var s Server
	if err := readJSON(path, &s); err != nil {
		return nil, err
	}
	s.Common.defaults("/run/vast/server-state.json")
	s.Rotation.defaults()
	if s.ListenPort == 0 {
		s.ListenPort = 51820
	}
	if s.UnderlayInterface == "" {
		s.UnderlayInterface = "eth0"
	}
	if s.Skew == 0 {
		s.Skew = 1
	}
	return &s, s.Validate()
}

// Validate checks a server config.
func (s *Server) Validate() error {
	if err := s.Common.validate(); err != nil {
		return err
	}
	if s.Skew < 0 || s.Skew > 5 {
		return errors.New("skew must be between 0 and 5")
	}
	if len(s.Peers) == 0 {
		return errors.New("at least one peer is required")
	}
	names := map[string]bool{}
	keys := map[wgtypes.Key]bool{}
	for i, p := range s.Peers {
		if p.Name == "" {
			return fmt.Errorf("peer %d: name is required", i)
		}
		if names[p.Name] {
			return fmt.Errorf("peer %q listed twice", p.Name)
		}
		if keys[p.PublicKey.Key] {
			return fmt.Errorf("peer %q reuses another peer's public key", p.Name)
		}
		names[p.Name], keys[p.PublicKey.Key] = true, true
		if len(p.AllowedIPs) == 0 {
			return fmt.Errorf("peer %q: allowed_ips is required", p.Name)
		}
		if err := s.Rotation.validate(p.Secret); err != nil {
			return fmt.Errorf("peer %q: %w", p.Name, err)
		}
	}
	return nil
}

// LoadClient reads, defaults and validates a client config file.
func LoadClient(path string) (*Client, error) {
	var c Client
	if err := readJSON(path, &c); err != nil {
		return nil, err
	}
	c.Common.defaults("/run/vast/client-state.json")
	c.Rotation.defaults()
	if c.ServerPort == 0 {
		c.ServerPort = 51820
	}
	if c.Keepalive.Duration == 0 {
		c.Keepalive.Duration = 25 * time.Second
	}
	return &c, c.Validate()
}

// Validate checks a client config.
func (c *Client) Validate() error {
	if err := c.Common.validate(); err != nil {
		return err
	}
	if c.ServerPublicKey.Key == (wgtypes.Key{}) {
		return errors.New("server_public_key is required")
	}
	if len(c.AllowedIPs) == 0 {
		return errors.New("allowed_ips is required")
	}
	if c.EndpointOverride != "" {
		if _, err := netip.ParseAddr(c.EndpointOverride); err != nil {
			return fmt.Errorf("endpoint_override: %w", err)
		}
	}
	return c.Rotation.validate(c.Secret)
}

func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// WriteJSON writes v to path, readable only by its owner.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}
