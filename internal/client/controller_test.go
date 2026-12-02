package client

import (
	"bytes"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"vast/internal/totp"
)

type fakeTunnel struct {
	endpoint netip.AddrPort
	sets     int
	hs       time.Time
}

func (f *fakeTunnel) SetEndpoint(a netip.AddrPort) error { f.endpoint = a; f.sets++; return nil }
func (f *fakeTunnel) LastHandshake() (time.Time, error)  { return f.hs, nil }

var (
	step    = 30 * time.Second
	timeout = 180 * time.Second
	t0      = time.Unix(1_800_000_000, 0)
)

func setup(t *testing.T, override netip.Addr) (*Controller, *fakeTunnel, *totp.Deriver) {
	t.Helper()
	d, err := totp.New(netip.MustParsePrefix("fd00:7a57::/64"), bytes.Repeat([]byte{0xa1}, 32), step)
	if err != nil {
		t.Fatal(err)
	}
	ft := &fakeTunnel{}
	c := New(d, 51820, timeout, ft, override, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return c, ft, d
}

func TestFollowsSequenceWhileDisconnected(t *testing.T) {
	c, ft, d := setup(t, netip.Addr{})
	for i := 0; i < 5; i++ {
		now := t0.Add(time.Duration(i) * step)
		if err := c.Tick(now); err != nil {
			t.Fatal(err)
		}
		want := netip.AddrPortFrom(d.Address(now), 51820)
		if ft.endpoint != want {
			t.Fatalf("step %d: endpoint %s want %s", i, ft.endpoint, want)
		}
	}
	// Ticks within one step must not touch the device.
	c.Tick(t0.Add(4*step + time.Second))
	c.Tick(t0.Add(4*step + 2*time.Second))
	if ft.sets != 5 {
		t.Fatalf("endpoint set %d times, want 5", ft.sets)
	}
}

func TestHoldsEndpointWhileConnected(t *testing.T) {
	c, ft, d := setup(t, netip.Addr{})
	c.Tick(t0)
	held := netip.AddrPortFrom(d.Address(t0), 51820)

	ft.hs = t0.Add(2 * time.Second)
	for i := 1; i <= 5; i++ {
		now := t0.Add(time.Duration(i) * step)
		ft.hs = now.Add(-10 * time.Second) // keep the session fresh
		c.Tick(now)
		if ft.endpoint != held {
			t.Fatalf("endpoint moved to %s during a live session", ft.endpoint)
		}
	}
	if !c.Snapshot().Connected {
		t.Fatal("snapshot should report connected")
	}
}

func TestResumesRotationWhenStale(t *testing.T) {
	c, ft, d := setup(t, netip.Addr{})
	c.Tick(t0)
	ft.hs = t0.Add(time.Second)
	c.Tick(t0.Add(step))

	later := t0.Add(timeout + 2*step)
	c.Tick(later)
	want := netip.AddrPortFrom(d.Address(later), 51820)
	if ft.endpoint != want {
		t.Fatalf("after stale session endpoint is %s, want %s", ft.endpoint, want)
	}
	if c.Snapshot().Connected {
		t.Fatal("snapshot still connected")
	}
}

func TestOverrideDisablesRotation(t *testing.T) {
	static := netip.MustParseAddr("fd00:7a57::10")
	c, ft, _ := setup(t, static)
	for i := 0; i < 4; i++ {
		c.Tick(t0.Add(time.Duration(i) * step))
	}
	if ft.endpoint != netip.AddrPortFrom(static, 51820) || ft.sets != 1 {
		t.Fatalf("override not honoured: %s after %d sets", ft.endpoint, ft.sets)
	}
}
