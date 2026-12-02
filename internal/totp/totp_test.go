package totp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"testing"
	"time"
)

var (
	testPrefix = netip.MustParsePrefix("fd00:7a57::/64")
	secretA    = bytes.Repeat([]byte{0xa1}, 32)
	secretB    = bytes.Repeat([]byte{0xb2}, 32)
)

func mustNew(t *testing.T, secret []byte, step time.Duration) *Deriver {
	t.Helper()
	d, err := New(testPrefix, secret, step)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestInterfaceIDMatchesSpec recomputes the identifier by hand, step by step,
// as written in the package doc and README.
func TestInterfaceIDMatchesSpec(t *testing.T) {
	secret, _ := hex.DecodeString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")
	for _, counter := range []uint64{0, 1, 56666666, 1<<63 + 7} {
		var msg [8]byte
		binary.BigEndian.PutUint64(msg[:], counter)
		m := hmac.New(sha256.New, secret)
		m.Write(msg[:])
		sum := m.Sum(nil)
		off := sum[31] & 0x0f
		var want [8]byte
		copy(want[:], sum[off:off+8])
		if got := InterfaceID(secret, counter); got != want && !reservedIID(want) {
			t.Fatalf("counter %d: got %x want %x", counter, got, want)
		}
	}
}

// TestKnownVector pins the output (cross-checked with openssl dgst -sha256 -mac HMAC) so an accidental change to the derivation,
// which would break every deployed client, fails loudly.
func TestKnownVector(t *testing.T) {
	secret, _ := hex.DecodeString("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")
	d := mustNew(t, secret, 30*time.Second)
	got := d.Address(time.Unix(1_700_000_000, 0)).String()
	const want = "fd00:7a57::7601:7444:9355:536f"
	if got != want {
		t.Fatalf("known vector changed: got %s want %s", got, want)
	}
}

func TestDeterministicAndPrefixPreserved(t *testing.T) {
	d1 := mustNew(t, secretA, 30*time.Second)
	d2 := mustNew(t, secretA, 30*time.Second)
	now := time.Unix(1_800_000_000, 0)
	a1, a2 := d1.Address(now), d2.Address(now)
	if a1 != a2 {
		t.Fatalf("same secret gave different addresses: %s vs %s", a1, a2)
	}
	if !testPrefix.Contains(a1) {
		t.Fatalf("address %s outside prefix %s", a1, testPrefix)
	}
}

func TestStableWithinStepChangesAcrossSteps(t *testing.T) {
	d := mustNew(t, secretA, 30*time.Second)
	start := time.Unix(1_800_000_010, 0).Truncate(30 * time.Second)
	first := d.Address(start)
	if last := d.Address(start.Add(29 * time.Second)); last != first {
		t.Fatalf("address changed inside one step: %s -> %s", first, last)
	}
	if next := d.Address(start.Add(30 * time.Second)); next == first {
		t.Fatalf("address did not rotate at the step boundary")
	}
}

func TestTenantsGetDistinctSequences(t *testing.T) {
	a := mustNew(t, secretA, 30*time.Second)
	b := mustNew(t, secretB, 30*time.Second)
	now := time.Unix(1_800_000_000, 0)
	seen := map[netip.Addr]string{}
	for i := 0; i < 1000; i++ {
		ts := now.Add(time.Duration(i) * 30 * time.Second)
		for name, d := range map[string]*Deriver{"a": a, "b": b} {
			addr := d.Address(ts)
			if prev, ok := seen[addr]; ok {
				t.Fatalf("collision at step %d between %s and %s: %s", i, prev, name, addr)
			}
			seen[addr] = name
		}
	}
}

func TestWindow(t *testing.T) {
	d := mustNew(t, secretA, 30*time.Second)
	now := time.Unix(1_800_000_000, 0)
	w := d.Window(now, 1, 1)
	want := []netip.Addr{
		d.Address(now.Add(-30 * time.Second)),
		d.Address(now),
		d.Address(now.Add(30 * time.Second)),
	}
	if len(w) != 3 {
		t.Fatalf("window size %d, want 3", len(w))
	}
	for i := range want {
		if w[i] != want[i] {
			t.Fatalf("window[%d] = %s want %s", i, w[i], want[i])
		}
	}
	if got := d.Window(time.Unix(0, 0), 2, 0); len(got) != 1 {
		t.Fatalf("window before epoch should clamp, got %d entries", len(got))
	}
}

func TestReservedIIDsAreAvoided(t *testing.T) {
	cases := [][8]byte{
		{},
		{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80},
		{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}
	for _, c := range cases {
		if !reservedIID(c) {
			t.Fatalf("%x should be reserved", c)
		}
		fixed := c
		for i := range fixed {
			fixed[i] ^= 0x55
		}
		if reservedIID(fixed) {
			t.Fatalf("fix for %x is still reserved", c)
		}
	}
	if reservedIID([8]byte{0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}) {
		t.Fatal("fdff:ffff:ffff:ff7f is not reserved")
	}
}

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name   string
		prefix string
		secret []byte
		step   time.Duration
	}{
		{"ipv4 prefix", "10.0.0.0/8", secretA, 30 * time.Second},
		{"prefix too long", "fd00::/96", secretA, 30 * time.Second},
		{"short secret", "fd00::/64", []byte("short"), 30 * time.Second},
		{"sub-second step", "fd00::/64", secretA, 500 * time.Millisecond},
		{"fractional step", "fd00::/64", secretA, 1500 * time.Millisecond},
	}
	for _, c := range cases {
		if _, err := New(netip.MustParsePrefix(c.prefix), c.secret, c.step); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
	if _, err := New(netip.MustParsePrefix("fd00:1:2::/48"), secretA, 30*time.Second); err != nil {
		t.Errorf("a /48 prefix should be accepted: %v", err)
	}
}
