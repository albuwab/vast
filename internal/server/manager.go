// Package server decides which derived IPv6 endpoint addresses the server
// exposes on its underlay at any moment.
//
// Every tenant (WireGuard peer) has its own TOTP secret, so its own address
// sequence. On each tick the manager:
//
//  1. exposes every tenant's rotating window (now-skew .. now+skew), so any
//     tenant can start a session at any time;
//  2. for each tenant with a live WireGuard session, finds the derived
//     address(es) the tenant's packets actually arrive on (from the gate's
//     flow log) and pins them, so the session keeps working after those
//     addresses rotate out of the window;
//  3. drops pins once the session goes stale.
//
// The manager is pure logic; Network does the side effects.
package server

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"vast/internal/config"
	"vast/internal/totp"
)

// PeerStatus is what WireGuard reports about a peer.
type PeerStatus struct {
	LastHandshake time.Time
	Endpoint      netip.AddrPort
}

// Flow is one (derived destination, remote source) pair the gate has seen
// recently.
type Flow struct {
	Dst, Src netip.Addr
}

// Network applies address and firewall changes on the underlay.
type Network interface {
	AddAddress(netip.Addr) error
	DelAddress(netip.Addr) error
	// SetGate replaces the set of destination addresses allowed to reach
	// the WireGuard port.
	SetGate([]netip.Addr) error
}

// Options are the manager's tunables.
type Options struct {
	Skew           int
	SessionTimeout time.Duration
	Logger         *slog.Logger
}

type tenant struct {
	name    string
	key     wgtypes.Key
	deriver *totp.Deriver

	// Session state.
	connected     bool
	lastHandshake time.Time
	endpoint      netip.AddrPort
	pins          map[netip.Addr]bool
	inferred      bool // pins guessed from handshake time, not observed
}

// Manager tracks tenants and the addresses exposed for them.
type Manager struct {
	opt      Options
	log      *slog.Logger
	net      Network
	tenants  []*tenant
	byKey    map[wgtypes.Key]*tenant
	plumbed  map[netip.Addr]bool
	gate     []netip.Addr
	gateSet  bool
	lookback int
	lastTick time.Time
}

// New builds a Manager for the given peers.
func New(rot config.Rotation, peers []config.ServerPeer, n Network, opt Options) (*Manager, error) {
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	m := &Manager{
		opt:     opt,
		log:     opt.Logger,
		net:     n,
		byKey:   map[wgtypes.Key]*tenant{},
		plumbed: map[netip.Addr]bool{},
	}
	step := rot.TimeStep.Duration
	// How far back a still-live session's first packet could have been.
	m.lookback = opt.Skew + int((opt.SessionTimeout+step-1)/step)
	for _, p := range peers {
		d, err := totp.New(rot.EndpointPrefix, p.Secret, step)
		if err != nil {
			return nil, fmt.Errorf("peer %s: %w", p.Name, err)
		}
		t := &tenant{name: p.Name, key: p.PublicKey.Key, deriver: d, pins: map[netip.Addr]bool{}}
		m.tenants = append(m.tenants, t)
		m.byKey[t.key] = t
	}
	return m, nil
}

// Tick runs one reconciliation pass. flows may be nil when the gate is off
// or could not be read.
func (m *Manager) Tick(now time.Time, peers map[wgtypes.Key]PeerStatus, flows []Flow) error {
	m.lastTick = now
	observedDst := map[netip.Addr]bool{}
	for _, f := range flows {
		observedDst[f.Dst] = true
	}

	for _, t := range m.tenants {
		st := peers[t.key]
		fresh := !st.LastHandshake.IsZero() && now.Sub(st.LastHandshake) < m.opt.SessionTimeout
		t.lastHandshake, t.endpoint = st.LastHandshake, st.Endpoint

		if !fresh {
			if t.connected {
				m.log.Info("session ended, releasing pins", "peer", t.name, "pins", sortedKeys(t.pins))
			}
			t.connected, t.inferred = false, false
			clear(t.pins)
			continue
		}
		if !t.connected {
			m.log.Info("session up", "peer", t.name, "endpoint", st.Endpoint)
		}
		t.connected = true
		m.updatePins(t, now, flows, observedDst)
	}
	return m.apply(m.desired(now))
}

func (m *Manager) updatePins(t *tenant, now time.Time, flows []Flow, observedDst map[netip.Addr]bool) {
	candidates := map[netip.Addr]bool{}
	for _, a := range t.deriver.Window(now, m.lookback, m.opt.Skew) {
		candidates[a] = true
	}
	for a := range t.pins {
		candidates[a] = true
	}

	src := t.endpoint.Addr().Unmap()
	next := map[netip.Addr]bool{}
	for _, f := range flows {
		if f.Src == src && candidates[f.Dst] {
			next[f.Dst] = true
		}
	}

	switch {
	case len(next) > 0:
		// Keep older pins while the gate still sees traffic to them (a
		// roaming client may briefly use two source addresses).
		for a := range t.pins {
			if observedDst[a] && !t.inferred {
				next[a] = true
			}
		}
		t.inferred = false
	case flows == nil && len(t.pins) == 0:
		// No flow log (gate disabled). Fall back to the window around the
		// handshake, which is where the client must have connected.
		for _, a := range t.deriver.Window(t.lastHandshake, m.opt.Skew, m.opt.Skew) {
			next[a] = true
		}
		t.inferred = true
	default:
		// Live session but nothing new observed this tick: keep what we have.
		return
	}

	for a := range next {
		if !t.pins[a] {
			m.log.Info("locking address for session", "peer", t.name, "address", a, "inferred", t.inferred)
		}
	}
	for a := range t.pins {
		if !next[a] {
			m.log.Info("unlocking address no longer in use", "peer", t.name, "address", a)
		}
	}
	t.pins = next
}

func (m *Manager) desired(now time.Time) map[netip.Addr]bool {
	want := map[netip.Addr]bool{}
	for _, t := range m.tenants {
		for _, a := range t.deriver.Window(now, m.opt.Skew, m.opt.Skew) {
			want[a] = true
		}
		for a := range t.pins {
			want[a] = true
		}
	}
	return want
}

func (m *Manager) apply(want map[netip.Addr]bool) error {
	var firstErr error
	keep := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	for _, a := range sortedKeys(want) {
		if m.plumbed[a] {
			continue
		}
		if err := m.net.AddAddress(a); err != nil {
			keep(fmt.Errorf("add %s: %w", a, err))
			continue
		}
		m.plumbed[a] = true
		m.log.Debug("added endpoint address", "address", a)
	}

	gate := sortedKeys(want)
	if !m.gateSet || !slices.Equal(gate, m.gate) {
		if err := m.net.SetGate(gate); err != nil {
			keep(fmt.Errorf("update gate: %w", err))
		} else {
			m.gate, m.gateSet = gate, true
		}
	}

	for _, a := range sortedKeys(m.plumbed) {
		if want[a] {
			continue
		}
		if err := m.net.DelAddress(a); err != nil {
			keep(fmt.Errorf("delete %s: %w", a, err))
			continue
		}
		delete(m.plumbed, a)
		m.log.Debug("removed endpoint address", "address", a)
	}
	return firstErr
}

// Cleanup removes every address the manager added.
func (m *Manager) Cleanup() {
	for a := range m.plumbed {
		if err := m.net.DelAddress(a); err != nil {
			m.log.Warn("cleanup", "address", a, "err", err)
		}
		delete(m.plumbed, a)
	}
}

// PeerSnapshot is one tenant's state.
type PeerSnapshot struct {
	Name          string       `json:"name"`
	PublicKey     string       `json:"public_key"`
	Connected     bool         `json:"connected"`
	Endpoint      string       `json:"endpoint,omitempty"`
	LastHandshake *time.Time   `json:"last_handshake,omitempty"`
	Current       netip.Addr   `json:"current"`
	Window        []netip.Addr `json:"window"`
	Pinned        []netip.Addr `json:"pinned"`
	PinsInferred  bool         `json:"pins_inferred,omitempty"`
}

// Snapshot is the server's state, written to the state file.
type Snapshot struct {
	Time    time.Time      `json:"time"`
	Counter uint64         `json:"counter"`
	Exposed []netip.Addr   `json:"exposed"`
	Peers   []PeerSnapshot `json:"peers"`
}

// Snapshot reports state as of the last tick.
func (m *Manager) Snapshot() Snapshot {
	now := m.lastTick
	s := Snapshot{Time: now, Exposed: sortedKeys(m.plumbed)}
	for _, t := range m.tenants {
		s.Counter = t.deriver.Counter(now)
		p := PeerSnapshot{
			Name:         t.name,
			PublicKey:    t.key.String(),
			Connected:    t.connected,
			Current:      t.deriver.Address(now),
			Window:       t.deriver.Window(now, m.opt.Skew, m.opt.Skew),
			Pinned:       sortedKeys(t.pins),
			PinsInferred: t.inferred,
		}
		if t.endpoint.IsValid() {
			p.Endpoint = t.endpoint.String()
		}
		if !t.lastHandshake.IsZero() {
			hs := t.lastHandshake
			p.LastHandshake = &hs
		}
		s.Peers = append(s.Peers, p)
	}
	return s
}

func sortedKeys(m map[netip.Addr]bool) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}
