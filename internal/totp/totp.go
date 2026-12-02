// Package totp derives time-based IPv6 endpoint addresses.
//
// It is TOTP (RFC 6238) with the one-time PIN swapped for a 64-bit IPv6
// interface identifier:
//
//	counter = floor(unix_time / step)
//	mac     = HMAC-SHA-256(secret, uint64_be(counter))
//	offset  = mac[31] & 0x0f
//	iid     = mac[offset : offset+8]
//	address = prefix[0:8] || iid
//
// The server and every client that shares a secret compute the same address
// for the same time step. Each tenant has its own secret, so each tenant gets
// its own address sequence inside the shared /64.
package totp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// MinSecretLen is the smallest shared secret accepted, in bytes.
const MinSecretLen = 16

// Deriver computes endpoint addresses for one shared secret.
type Deriver struct {
	prefix netip.Prefix
	secret []byte
	step   time.Duration
}

// New returns a Deriver. The prefix has to be IPv6 and no longer than /64,
// because the derived identifier fills the low 64 bits.
func New(prefix netip.Prefix, secret []byte, step time.Duration) (*Deriver, error) {
	if !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		return nil, fmt.Errorf("endpoint prefix %s is not IPv6", prefix)
	}
	if prefix.Bits() > 64 {
		return nil, fmt.Errorf("endpoint prefix %s is longer than /64", prefix)
	}
	if len(secret) < MinSecretLen {
		return nil, fmt.Errorf("shared secret is %d bytes, need at least %d", len(secret), MinSecretLen)
	}
	if step < time.Second || step%time.Second != 0 {
		return nil, errors.New("time step must be a whole number of seconds, at least 1s")
	}
	s := make([]byte, len(secret))
	copy(s, secret)
	return &Deriver{prefix: prefix.Masked(), secret: s, step: step}, nil
}

// Step returns the configured time step.
func (d *Deriver) Step() time.Duration { return d.step }

// Counter returns the time-step counter for t.
func (d *Deriver) Counter(t time.Time) uint64 {
	return Counter(t, d.step)
}

// Counter returns floor(unix(t) / step). Times before the epoch map to 0.
func Counter(t time.Time, step time.Duration) uint64 {
	u := t.Unix()
	if u < 0 {
		return 0
	}
	return uint64(u) / uint64(step/time.Second)
}

// InterfaceID returns the 64-bit interface identifier for a counter value.
func InterfaceID(secret []byte, counter uint64) [8]byte {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha256.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f // 0..15, so offset+8 <= 23 < 32
	var iid [8]byte
	copy(iid[:], sum[offset:offset+8])

	if reservedIID(iid) {
		// Both ends apply the same deterministic fix, so this stays in sync.
		for i := range iid {
			iid[i] ^= 0x55
		}
	}
	return iid
}

// reservedIID reports interface IDs that must not be assigned to a host:
// the subnet-router anycast ID (all zeros, RFC 4291) and the reserved
// subnet anycast range fdff:ffff:ffff:ff80-ffff (RFC 5453).
func reservedIID(iid [8]byte) bool {
	if iid == [8]byte{} {
		return true
	}
	return iid[0] == 0xfd && iid[1] == 0xff && iid[2] == 0xff && iid[3] == 0xff &&
		iid[4] == 0xff && iid[5] == 0xff && iid[6] == 0xff && iid[7] >= 0x80
}

// AddressAt returns the endpoint address for a counter value.
func (d *Deriver) AddressAt(counter uint64) netip.Addr {
	b := d.prefix.Addr().As16()
	iid := InterfaceID(d.secret, counter)
	copy(b[8:], iid[:])
	return netip.AddrFrom16(b)
}

// Address returns the endpoint address for the time step containing t.
func (d *Deriver) Address(t time.Time) netip.Addr {
	return d.AddressAt(d.Counter(t))
}

// Window returns the addresses for counters [c-back, c+ahead], where c is
// the counter for t, oldest first. Steps before counter 0 are skipped.
func (d *Deriver) Window(t time.Time, back, ahead int) []netip.Addr {
	c := int64(d.Counter(t))
	out := make([]netip.Addr, 0, back+ahead+1)
	for i := c - int64(back); i <= c+int64(ahead); i++ {
		if i < 0 {
			continue
		}
		out = append(out, d.AddressAt(uint64(i)))
	}
	return out
}
