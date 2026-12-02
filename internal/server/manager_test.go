package server

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"vast/internal/config"
	"vast/internal/totp"
)

type fakeNet struct {
	addrs   map[netip.Addr]bool
	gate    []netip.Addr
	adds    int
	gateOps int
	failAdd netip.Addr
}

func newFakeNet() *fakeNet { return &fakeNet{addrs: map[netip.Addr]bool{}} }

func (f *fakeNet) AddAddress(a netip.Addr) error {
	if a == f.failAdd {
		return errors.New("boom")
	}
	f.adds++
	f.addrs[a] = true
	return nil
}
func (f *fakeNet) DelAddress(a netip.Addr) error { delete(f.addrs, a); return nil }
func (f *fakeNet) SetGate(a []netip.Addr) error {
	f.gateOps++
	f.gate = slices.Clone(a)
	return nil
}

var (
	prefix  = netip.MustParsePrefix("fd00:7a57::/64")
	step    = 30 * time.Second
	timeout = 180 * time.Second
	t0      = time.Unix(1_800_000_000, 0) // a step boundary
)

type peerFixture struct {
	cfg config.ServerPeer
	d   *totp.Deriver
	src netip.Addr
}

func newPeer(t *testing.T, name string, fill byte, src string) peerFixture {
	t.Helper()
	k, _ := wgtypes.GeneratePrivateKey()
	secret := bytes.Repeat([]byte{fill}, 32)
	d, err := totp.New(prefix, secret, step)
	if err != nil {
		t.Fatal(err)
	}
	return peerFixture{
		cfg: config.ServerPeer{Name: name, PublicKey: config.Key{Key: k.PublicKey()}, Secret: secret},
		d:   d,
		src: netip.MustParseAddr(src),
	}
}

func newManager(t *testing.T, n Network, peers ...peerFixture) *Manager {
	t.Helper()
	var cfgs []config.ServerPeer
	for _, p := range peers {
		cfgs = append(cfgs, p.cfg)
	}
	rot := config.Rotation{EndpointPrefix: prefix, TimeStep: config.Duration{Duration: step}}
	m, err := New(rot, cfgs, n, Options{
		Skew:           1,
		SessionTimeout: timeout,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (p peerFixture) status(hs time.Time) PeerStatus {
	return PeerStatus{LastHandshake: hs, Endpoint: netip.AddrPortFrom(p.src, 40000)}
}

func set(addrs ...netip.Addr) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, a := range addrs {
		m[a] = true
	}
	return m
}

func equalSet(t *testing.T, what string, got map[netip.Addr]bool, want map[netip.Addr]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %v want %v", what, sortedKeys(got), sortedKeys(want))
	}
	for a := range want {
		if !got[a] {
			t.Fatalf("%s: missing %s (got %v)", what, a, sortedKeys(got))
		}
	}
}

func TestIdleTenantsRotate(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)

	if err := m.Tick(t0, nil, []Flow{}); err != nil {
		t.Fatal(err)
	}
	first := set(alice.d.Window(t0, 1, 1)...)
	equalSet(t, "addresses at t0", n.addrs, first)
	equalSet(t, "gate at t0", set(n.gate...), first)

	later := t0.Add(5 * step)
	m.Tick(later, nil, []Flow{})
	want := set(alice.d.Window(later, 1, 1)...)
	equalSet(t, "addresses after rotation", n.addrs, want)
	for a := range first {
		if n.addrs[a] {
			t.Fatalf("stale address %s was not removed", a)
		}
	}
}

func TestSessionPinsTheAddressInUse(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)

	connectAt := t0.Add(3 * time.Second)
	used := alice.d.Address(connectAt)
	flows := []Flow{{Dst: used, Src: alice.src}}
	peers := map[wgtypes.Key]PeerStatus{alice.cfg.PublicKey.Key: alice.status(connectAt)}
	m.Tick(connectAt.Add(time.Second), peers, flows)

	snap := m.Snapshot()
	if !snap.Peers[0].Connected || !slices.Equal(snap.Peers[0].Pinned, []netip.Addr{used}) {
		t.Fatalf("expected %s pinned, got %+v", used, snap.Peers[0])
	}

	// Ten steps later the address is far outside the window but the session
	// is still live (WireGuard re-handshakes every ~2 minutes).
	later := t0.Add(10 * step)
	peers[alice.cfg.PublicKey.Key] = alice.status(later.Add(-60 * time.Second))
	m.Tick(later, peers, flows)
	if !n.addrs[used] || !slices.Contains(n.gate, used) {
		t.Fatalf("pinned address %s was withdrawn during a live session", used)
	}
	// Rotation for new sessions continues alongside the pin.
	for _, a := range alice.d.Window(later, 1, 1) {
		if !n.addrs[a] {
			t.Fatalf("current window address %s missing while locked", a)
		}
	}
}

func TestPinReleasedWhenSessionGoesStale(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)

	used := alice.d.Address(t0)
	flows := []Flow{{Dst: used, Src: alice.src}}
	peers := map[wgtypes.Key]PeerStatus{alice.cfg.PublicKey.Key: alice.status(t0)}
	m.Tick(t0.Add(time.Second), peers, flows)

	stale := t0.Add(timeout + step)
	m.Tick(stale, peers, nil)
	if n.addrs[used] {
		t.Fatalf("address %s still exposed after the session went stale", used)
	}
	if m.Snapshot().Peers[0].Connected {
		t.Fatal("peer still reported connected")
	}
}

func TestMultiTenantIsolation(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	bob := newPeer(t, "bob", 0xb2, "fd00:7a57::21")
	carol := newPeer(t, "carol", 0xc3, "fd00:7a57::22")
	m := newManager(t, n, alice, bob, carol)

	aAddr := alice.d.Address(t0)
	bAddr := bob.d.Address(t0.Add(step)) // bob connects a step later
	flows := []Flow{{Dst: aAddr, Src: alice.src}, {Dst: bAddr, Src: bob.src}}
	peers := map[wgtypes.Key]PeerStatus{
		alice.cfg.PublicKey.Key: alice.status(t0),
		bob.cfg.PublicKey.Key:   bob.status(t0.Add(step)),
	}
	m.Tick(t0.Add(step+time.Second), peers, flows)

	snap := m.Snapshot()
	byName := map[string]PeerSnapshot{}
	for _, p := range snap.Peers {
		byName[p.Name] = p
	}
	if !slices.Equal(byName["alice"].Pinned, []netip.Addr{aAddr}) {
		t.Fatalf("alice pins %v, want [%s]", byName["alice"].Pinned, aAddr)
	}
	if !slices.Equal(byName["bob"].Pinned, []netip.Addr{bAddr}) {
		t.Fatalf("bob pins %v, want [%s]", byName["bob"].Pinned, bAddr)
	}
	if byName["carol"].Connected || len(byName["carol"].Pinned) != 0 {
		t.Fatalf("carol has no session but got %+v", byName["carol"])
	}
	if aAddr == bAddr {
		t.Fatal("tenants share an address")
	}

	// A flow from bob's source to alice's address must not pin it for bob.
	flows = append(flows, Flow{Dst: alice.d.Address(t0.Add(step)), Src: bob.src})
	m.Tick(t0.Add(step+2*time.Second), peers, flows)
	for _, p := range m.Snapshot().Peers {
		if p.Name == "bob" && len(p.Pinned) != 1 {
			t.Fatalf("bob picked up another tenant's address: %v", p.Pinned)
		}
	}
}

func TestLateObservedAddressIsRepinned(t *testing.T) {
	// The client connected on an address that has since left the window
	// before the server noticed. It must be put back.
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)

	old := alice.d.Address(t0)
	later := t0.Add(3 * step)
	m.Tick(later, nil, []Flow{})
	if n.addrs[old] {
		t.Fatal("precondition: old address should be withdrawn")
	}
	peers := map[wgtypes.Key]PeerStatus{alice.cfg.PublicKey.Key: alice.status(later.Add(-time.Second))}
	m.Tick(later, peers, []Flow{{Dst: old, Src: alice.src}})
	if !n.addrs[old] {
		t.Fatal("address in use by a live session was not restored")
	}
}

func TestSpoofedFlowIgnored(t *testing.T) {
	// Traffic to alice's address from somewhere other than alice's
	// authenticated endpoint does not create a pin.
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)
	attacker := netip.MustParseAddr("fd00:7a57::666")

	peers := map[wgtypes.Key]PeerStatus{alice.cfg.PublicKey.Key: alice.status(t0)}
	m.Tick(t0, peers, []Flow{{Dst: alice.d.Address(t0.Add(-step)), Src: attacker}})
	if p := m.Snapshot().Peers[0]; len(p.Pinned) != 0 {
		t.Fatalf("spoofed flow pinned %v", p.Pinned)
	}
}

func TestInferredPinsWithoutGate(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)
	peers := map[wgtypes.Key]PeerStatus{alice.cfg.PublicKey.Key: alice.status(t0)}
	m.Tick(t0, peers, nil)
	p := m.Snapshot().Peers[0]
	if !p.PinsInferred {
		t.Fatalf("expected inferred pins, got %+v", p)
	}
	equalSet(t, "inferred pins", set(p.Pinned...), set(alice.d.Window(t0, 1, 1)...))
}

func TestGateOnlyRewrittenOnChange(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)
	m.Tick(t0, nil, []Flow{})
	m.Tick(t0.Add(time.Second), nil, []Flow{})
	m.Tick(t0.Add(2*time.Second), nil, []Flow{})
	if n.gateOps != 1 || n.adds != 3 {
		t.Fatalf("expected 1 gate write and 3 adds, got %d and %d", n.gateOps, n.adds)
	}
}

func TestFailedAddIsRetried(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)
	n.failAdd = alice.d.Address(t0)
	if err := m.Tick(t0, nil, []Flow{}); err == nil {
		t.Fatal("expected the add failure to be reported")
	}
	n.failAdd = netip.Addr{}
	if err := m.Tick(t0.Add(time.Second), nil, []Flow{}); err != nil {
		t.Fatal(err)
	}
	if !n.addrs[alice.d.Address(t0)] {
		t.Fatal("failed address was not retried")
	}
}

func TestCleanup(t *testing.T) {
	n := newFakeNet()
	alice := newPeer(t, "alice", 0xa1, "fd00:7a57::20")
	m := newManager(t, n, alice)
	m.Tick(t0, nil, []Flow{})
	m.Cleanup()
	if len(n.addrs) != 0 {
		t.Fatalf("cleanup left %v", sortedKeys(n.addrs))
	}
}
