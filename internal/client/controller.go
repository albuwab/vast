// Package client keeps a WireGuard peer's endpoint pointed at the server's
// current derived address.
//
// While no session is live, the endpoint follows the TOTP sequence step by
// step. Once a handshake completes the endpoint is held (the server has
// pinned that address for us) until the session goes stale; then the
// controller goes back to following the sequence.
package client

import (
	"log/slog"
	"net/netip"
	"time"

	"vast/internal/totp"
)

// Tunnel is the WireGuard peer the controller steers.
type Tunnel interface {
	SetEndpoint(netip.AddrPort) error
	LastHandshake() (time.Time, error)
}

// Controller is the client control loop state.
type Controller struct {
	d        *totp.Deriver
	port     uint16
	timeout  time.Duration
	tun      Tunnel
	log      *slog.Logger
	override netip.Addr

	endpoint      netip.AddrPort
	holding       bool
	lastHandshake time.Time
	lastTick      time.Time
}

// New returns a Controller. A valid override fixes the endpoint and turns
// rotation off (used to show that the server's static address is closed).
func New(d *totp.Deriver, port uint16, sessionTimeout time.Duration, tun Tunnel, override netip.Addr, log *slog.Logger) *Controller {
	if log == nil {
		log = slog.Default()
	}
	return &Controller{d: d, port: port, timeout: sessionTimeout, tun: tun, override: override, log: log}
}

// Tick runs one pass of the loop.
func (c *Controller) Tick(now time.Time) error {
	c.lastTick = now
	hs, err := c.tun.LastHandshake()
	if err != nil {
		return err
	}
	c.lastHandshake = hs
	live := !hs.IsZero() && now.Sub(hs) < c.timeout && c.endpoint.IsValid()

	if live {
		if !c.holding {
			c.log.Info("session up, holding endpoint", "endpoint", c.endpoint)
		}
		c.holding = true
		return nil
	}
	if c.holding {
		c.log.Info("session stale, resuming rotation", "last_handshake", hs)
	}
	c.holding = false

	target := c.override
	if !target.IsValid() {
		target = c.d.Address(now)
	}
	want := netip.AddrPortFrom(target, c.port)
	if want == c.endpoint {
		return nil
	}
	if err := c.tun.SetEndpoint(want); err != nil {
		return err
	}
	c.log.Info("endpoint rotated", "endpoint", want, "counter", c.d.Counter(now))
	c.endpoint = want
	return nil
}

// Snapshot is the client's state, written to the state file.
type Snapshot struct {
	Time          time.Time  `json:"time"`
	Counter       uint64     `json:"counter"`
	Endpoint      string     `json:"endpoint"`
	Connected     bool       `json:"connected"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	Override      bool       `json:"override,omitempty"`
}

// Snapshot reports state as of the last tick.
func (c *Controller) Snapshot() Snapshot {
	s := Snapshot{
		Time:      c.lastTick,
		Counter:   c.d.Counter(c.lastTick),
		Connected: c.holding,
		Override:  c.override.IsValid(),
	}
	if c.endpoint.IsValid() {
		s.Endpoint = c.endpoint.String()
	}
	if !c.lastHandshake.IsZero() {
		hs := c.lastHandshake
		s.LastHandshake = &hs
	}
	return s
}
