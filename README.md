
# VAST - Volatile Automatically Sparse Termination

**A WireGuard endpoint that hides in IPv6 address space. (FULL DISCLOSURE Opus 5.5 wrote most of this.)**

Who ever said security through obscurity is no security at all was just not hiding well enough. 
A normal VPN server sits on one well-known address and port, and anyone can
find it, scan it, fingerprint it or flood it. A /64 IPv6 subnet holds 2⁶⁴
addresses, far too many to scan. vast puts the server's WireGuard endpoint
at an address derived from a shared secret and the current time, the same
way TOTP derives a one-time PIN, and moves it every 30 seconds. Only someone
holding the secret knows where the server is listening right now. Everything
else that arrives on the WireGuard port, including traffic to the server's
real static address, is dropped by the kernel before WireGuard sees it.

Each tenant (WireGuard peer) has its own secret, so each tenant has its own
private sequence of addresses inside the shared /64. Once a tenant connects,
the address its session is using is **locked**: it stays up for as long as
the session is live, even after it rotates out of the schedule. New tenants
can still connect on their own rotating addresses at the same time.

The server and client are written in Go, run as containers, and use either
kernel WireGuard or an embedded userspace WireGuard (wireguard-go).

---

## How it works

### 1. Address derivation (TOTP → IPv6)

This is RFC 6238 TOTP with HMAC-SHA-256, keeping 64 bits of the MAC instead
of reducing it to a 6-digit PIN:

```
counter   = floor(unix_time / time_step)              # time_step = 30s
mac       = HMAC-SHA-256(secret, uint64_big_endian(counter))
offset    = mac[31] & 0x0f                            # RFC 4226 dynamic truncation
iid       = mac[offset : offset+8]                    # 64-bit interface ID
address   = endpoint_prefix[0:64] || iid
```

Example: prefix `fd00:7a57::/64`, step 30s, and the 32-byte secret
`1234…cdef` at unix time 1700000000 (counter 56666666) give
`fd00:7a57::7601:7444:9355:536f`.
This vector is pinned in `internal/totp/totp_test.go` and was cross-checked
with `openssl dgst -sha256 -mac HMAC`.

Interface IDs that RFC 4291/5453 reserve (all zeros, and `fdff:ffff:ffff:ff80`
up to `…ffff`) are XORed with `0x55…`, deterministically on both ends.

You can try it with `vast derive -secret <hex> -prefix fd00:7a57::/64`.

### 2. The server

On every tick (2s by default) the server:

1. **Exposes each tenant's window.** For every tenant it adds the addresses
   for counters `now-1`, `now` and `now+1` to the uplink as `/128`s.
   The ±1 step (`skew`) absorbs clock drift between the two ends.
   Addresses that leave the window are removed.
2. **Gates the WireGuard port with nftables.** WireGuard listens on every
   address, so without a gate the static address would still answer and
   rotation would hide nothing. The gate:
   ```
   meta nfproto ipv4 udp dport 51820                 drop   # no IPv4 at all
   udp dport 51820 ip6 daddr != @endpoints           drop   # not a live derived address
   udp dport 51820 update @seen { ip6 daddr . ip6 saddr }   # remember who used which address
   ```
   `@endpoints` is replaced in one atomic transaction whenever the exposed
   set changes.
3. **Locks addresses in use.** For each tenant with a live WireGuard
   session (last handshake under 180s ago), it looks up the tenant's
   authenticated endpoint address in `@seen`. It then pins whichever of that
   tenant's derived addresses the traffic is arriving on. Pinned addresses
   stay on the uplink and in the gate regardless of the schedule.
   Only an address that (a) came from this tenant's own secret and (b) was
   used by this tenant's authenticated source address can be pinned, so one
   tenant cannot pin another's address, and spoofed traffic pins nothing.
4. **Releases locks** once the session goes stale, or once the gate stops
   seeing traffic to a pinned address.

The lock is per tenant. While Alice is locked, Bob's and Carol's addresses
keep rotating, and Alice's own window keeps rotating too, so a restarted
Alice client can reconnect straight away on a fresh address.

### 3. The client

```
loop every tick:
    if handshake is fresh (< session_timeout):
        hold the current endpoint             # the server has locked it
    else:
        endpoint = [derive(now)]:51820        # follow the schedule
        set it on the peer, with persistent-keepalive to trigger a handshake
```

### 4. A session, end to end

```
 t=0s    client derives A0, sets endpoint [A0]:51820, sends a handshake initiation
         server: A0 is in alice's window → gate passes it → WireGuard completes the handshake
         gate records (A0, alice-src) in @seen
 t=2s    server tick: alice live, flow (A0, alice-src) → lock A0
         client tick: handshake fresh → hold [A0]
 t=30s+  schedule moves on to A1, A2, …; A0 leaves the window, but it is pinned so it stays
         other tenants keep connecting on their own rotating addresses
 ...     WireGuard re-handshakes every ~2 min over [A0]; keepalives every 25s
 stop    no handshake for 180s → server unpins A0 → client goes back to following the schedule
```

---

## Security properties and limits

What vast gives you:

- **No fixed listener.** Nothing answers on the static address. On the
  WireGuard port the server is reachable only at addresses that can't be
  predicted without a tenant's secret. Scanning a /64 is not feasible.
- **Exposure that tracks tenants.** Each tenant's addresses are valid for
  about 90 seconds at a time. A leaked address is useless after that unless
  it is locked by a live session.
- **Tenant isolation.** Each tenant has its own secret and address sequence.
  Knowing Alice's secret tells you nothing about Bob's addresses.
- **Defence in depth.** This sits in front of WireGuard; it doesn't replace
  it. WireGuard's own authentication still decides who gets in. The
  integration test `mallory` holds valid WireGuard keys but the wrong TOTP
  secret, and `eve` has everything but dials the static address. Neither
  gets in.

What it does **not** do:

- **Hide you from an on-path observer.** Someone who can see your traffic
  sees the locked address for as long as the session lasts. This defends
  against discovery and off-path targeting, not traffic analysis.
- **Survive bad clocks.** Both ends need NTP. Drift beyond `skew × time_step`
  (30s by default) stops new sessions from starting; live sessions are
  unaffected.
- **Protect the secrets for you.** The server stores every tenant's secret.
  Treat the config like a private key (`genconf` writes files with mode 0600).
- **Work without a routable /64.** The server needs a prefix it can add
  arbitrary addresses from: an on-link /64 (as in the Docker demo), or a
  prefix routed to it. Cloud providers often require prefix delegation or
  an NDP proxy. However, residential ISP's tend to be lousy with IPv6 addresses; 
  you probably have a /64 issued to your home router right now!

Scaling: each idle tenant costs 3 addresses (plus any pins) on the uplink.
The `@seen` set holds up to 65,535 flows.

---

## Repository layout

```
cmd/vast/              CLI: server, client, genconf, derive, status
internal/totp/         address derivation (the protocol core)
internal/server/       rotation, locking and multi-tenancy logic (pure, unit tested)
internal/client/       endpoint follow/hold logic (pure, unit tested)
internal/netctl/       iproute2 + nftables driver, the gate ruleset
internal/wgdev/        WireGuard device: kernel, or embedded wireguard-go, via wgctrl
internal/config/       JSON config, validation, key/secret generation
deploy/                docker-compose demo (server + alice + bob, IPv6-only)
test/integration/      end-to-end container tests
prototype/             the original bash/Go sketches this grew from
```

## Quick start

Requirements: Go 1.25+, Docker 28+ with Compose v2 for IPv6-only networks (tested on Docker 28.1.1 and Compose 2.35.1),
and either the `wireguard` kernel module (it autoloads on most distros) or
`/dev/net/tun` for the userspace fallback.

```sh
make conf          # writes conf/server.json, conf/alice.json, conf/bob.json
make demo          # builds the image and starts server, alice and bob
```

In another terminal:

```sh
docker compose -f deploy/docker-compose.yml exec alice ping fd00:5a57:1::1   # through the tunnel
docker compose -f deploy/docker-compose.yml exec server vast status          # exposed / pinned addresses
docker compose -f deploy/docker-compose.yml exec server ip -6 addr show eth0
docker compose -f deploy/docker-compose.yml exec server nft list table inet vast
```

Outside Docker the binary works the same way. Run it as root, or give it
`CAP_NET_ADMIN`:

```sh
vast server -config /etc/vast/server.json
vast client -config /etc/vast/client.json
```

## Configuration

`vast genconf` writes matched files. The main fields:

| Field | Role | Default | Meaning |
|---|---|---|---|
| `endpoint_prefix` | both | — | Underlay prefix (≤ /64) the server's addresses are drawn from. **Must match.** |
| `time_step` | both | `30s` | Rotation interval. **Must match.** |
| `secret` | both | — | Per-tenant hex secret, at least 16 bytes (genconf: 32). **Must match per tenant.** |
| `skew` | server | `1` | Steps either side of now kept open. |
| `session_timeout` | both | `180s` | Handshake age after which a session counts as gone (WireGuard's REJECT_AFTER_TIME). |
| `underlay_interface` | server | `eth0` | Where derived addresses are added. |
| `firewall` | server | `true` | The nftables gate. Without it the static address still accepts WireGuard. |
| `mode` | both | `auto` | `kernel`, `userspace` (wireguard-go), or `auto`: try kernel first. |
| `tick` | both | `2s` | Control-loop interval. |
| `endpoint_override` | client | — | Test-only: dial a fixed address with rotation off. |

## Tests

```sh
make test          # unit tests, no privileges needed
make integration   # end-to-end in Docker, about 90s
```

**Unit tests** cover:

- the derivation: the known vector, determinism, per-step behaviour,
  tenant separation and reserved IDs;
- the server state machine against a fake network: rotation, locking,
  release, multi-tenant isolation, spoofed flows, re-pinning an address that
  rotated out before it was seen, retry after failure, and cleanup;
- the client follow/hold logic;
- config validation and generation, the nftables ruleset, and parsing of
  real `nft -j` output.

The **integration tests** start a server and four clients on an IPv6-only
Docker network, with a 10s time step, and check that:

| Test | Checks |
|---|---|
| `TenantsReachServerThroughTunnel` | alice and bob ping the server's tunnel address |
| `EachTenantLocksItsOwnAddress` | each client's endpoint is pinned on the server, with no overlap between tenants |
| `LockedAddressSurvivesRotation` | after 3 steps alice's address has left the schedule but is still pinned and still carries traffic |
| `IdleTenantKeepsRotating` | carol (no client) rotates, new addresses appear on `eth0`, expired ones are removed |
| `ExposedAddressesMatchGate` | everything exposed is on `eth0` and in the nft set; the static address isn't |
| `WrongSecretCannotConnect` | mallory (valid keys, wrong secret) never gets a handshake |
| `StaticAddressIsGated` | eve (dials the static address) is dropped by the gate; the drop counter goes up |
| `ClientRestartReconnects` | a restarted client reconnects on a fresh address, and that address gets pinned |
| `ServerShutsDownGracefully` | SIGTERM goes through the clean-up path |


## Possible next steps

- Routed-prefix and NDP-proxy deployment notes for cloud hosts.
- Domain separation in the HMAC input, such as `"vast/v1" || counter`.
  This would be a protocol version bump.
- Export metrics (exposed addresses, locks, gate drops) to Prometheus.
- Generate wg-quick/mobile profiles for clients that can't run the daemon.
  Such a client would need a helper to keep its endpoint updated.
