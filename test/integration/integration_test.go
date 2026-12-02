//go:build integration

// Integration tests: bring up a server and four clients in containers on an
// IPv6-only Docker network and check the protocol end to end.
//
//	go test -tags integration -v ./test/integration/
//
// Needs Docker with Compose v2, permission to run containers with
// NET_ADMIN, and either the wireguard kernel module or /dev/net/tun.
//
// Topology (underlay fd00:7a57::/64, tunnel fd00:5a57:1::/64):
//
//	server  ::10  three tenants' rotating addresses on eth0
//	alice   ::20  valid tenant
//	bob     ::21  valid tenant
//	mallory ::66  registered keys, wrong TOTP secret        -> must fail
//	eve     ::67  correct keys and secret, dials ::10       -> must fail
//	carol         registered on the server, no client       -> keeps rotating
package integration

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"vast/internal/config"
)

const (
	project      = "vast-it"
	step         = 10 * time.Second
	serverTunnel = "fd00:5a57:1::1"
	serverStatic = "fd00:7a57::10"
)

var (
	repoRoot  string
	configDir string
)

type peerState struct {
	Name      string       `json:"name"`
	Connected bool         `json:"connected"`
	Endpoint  string       `json:"endpoint"`
	Current   netip.Addr   `json:"current"`
	Window    []netip.Addr `json:"window"`
	Pinned    []netip.Addr `json:"pinned"`
}

type serverState struct {
	Time    time.Time    `json:"time"`
	Counter uint64       `json:"counter"`
	Exposed []netip.Addr `json:"exposed"`
	Peers   []peerState  `json:"peers"`
	Gate    struct {
		Enabled bool   `json:"enabled"`
		Drops   uint64 `json:"drops"`
	} `json:"gate"`
}

type clientState struct {
	Counter   uint64 `json:"counter"`
	Endpoint  string `json:"endpoint"`
	Connected bool   `json:"connected"`
}

func TestMain(m *testing.M) {
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		fmt.Println("SKIP: docker compose not available:", err)
		os.Exit(0)
	}
	_, file, _, _ := runtime.Caller(0)
	repoRoot = filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))

	var err error
	configDir, err = os.MkdirTemp("", "vast-it-")
	if err != nil {
		panic(err)
	}
	if err := writeConfigs(configDir); err != nil {
		panic(err)
	}

	compose("down", "-v", "--remove-orphans", "-t", "1") // leftovers from an aborted run
	if out, err := compose("up", "-d", "--build", "--wait"); err != nil {
		fmt.Printf("compose up failed: %v\n%s\n", err, out)
		cleanup()
		os.Exit(1)
	}
	if err := waitConnected(90*time.Second, "alice", "bob"); err != nil {
		fmt.Println("clients never connected:", err)
		dumpLogs()
		cleanup()
		os.Exit(1)
	}

	code := m.Run()
	if code != 0 {
		dumpLogs()
	}
	cleanup()
	os.Exit(code)
}

func writeConfigs(dir string) error {
	srv, clients, err := config.Generate(config.GenerateOptions{
		Peers:          []string{"alice", "bob", "carol", "mallory", "eve"},
		EndpointPrefix: netip.MustParsePrefix("fd00:7a57::/64"),
		TunnelPrefix:   netip.MustParsePrefix("fd00:5a57:1::/64"),
		TimeStep:       step,
	})
	if err != nil {
		return err
	}
	srv.Tick = config.Duration{Duration: time.Second}
	if err := config.WriteJSON(filepath.Join(dir, "server.json"), srv); err != nil {
		return err
	}

	// mallory: valid WireGuard identity, but a secret the server doesn't know.
	bad := make([]byte, 32)
	rand.Read(bad)
	clients["mallory"].Secret = bad
	// eve: everything correct, but she skips the derivation and dials the
	// server's well-known static address.
	clients["eve"].EndpointOverride = serverStatic

	for name, c := range clients {
		if name == "carol" {
			continue // carol has no running client
		}
		c.Tick = config.Duration{Duration: time.Second}
		if err := config.WriteJSON(filepath.Join(dir, name+".json"), c); err != nil {
			return err
		}
	}
	return nil
}

func compose(args ...string) ([]byte, error) {
	base := []string{"compose", "-p", project,
		"-f", filepath.Join(repoRoot, "deploy", "docker-compose.yml"),
		"-f", filepath.Join(repoRoot, "test", "integration", "compose.yml")}
	cmd := exec.Command("docker", append(base, args...)...)
	cmd.Env = append(os.Environ(), "VAST_CONFIG_DIR="+configDir)
	return cmd.CombinedOutput()
}

func cleanup() {
	compose("down", "-v", "--remove-orphans", "-t", "1")
	os.RemoveAll(configDir)
}

func dumpLogs() {
	out, _ := compose("logs", "--no-color", "--tail", "60")
	fmt.Printf("---- container logs ----\n%s\n", out)
}

func run(t *testing.T, service string, args ...string) (string, error) {
	t.Helper()
	out, err := compose(append([]string{"exec", "-T", service}, args...)...)
	return string(out), err
}

func readServer(t *testing.T) serverState {
	t.Helper()
	out, err := compose("exec", "-T", "server", "vast", "status", "server")
	if err != nil {
		t.Fatalf("read server state: %v\n%s", err, out)
	}
	var s serverState
	if err := json.Unmarshal(out, &s); err != nil {
		t.Fatalf("decode server state: %v\n%s", err, out)
	}
	return s
}

func readClient(t *testing.T, name string) clientState {
	t.Helper()
	out, err := compose("exec", "-T", name, "vast", "status", "client")
	if err != nil {
		t.Fatalf("read %s state: %v\n%s", name, err, out)
	}
	var s clientState
	if err := json.Unmarshal(out, &s); err != nil {
		t.Fatalf("decode %s state: %v\n%s", name, err, out)
	}
	return s
}

func (s serverState) peer(t *testing.T, name string) peerState {
	t.Helper()
	for _, p := range s.Peers {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("peer %s missing from server state", name)
	return peerState{}
}

func waitConnected(limit time.Duration, names ...string) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		ok := true
		for _, n := range names {
			out, err := compose("exec", "-T", n, "vast", "status", "client")
			var s clientState
			if err != nil || json.Unmarshal(out, &s) != nil || !s.Connected {
				ok = false
				break
			}
		}
		if ok {
			return nil
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("%v not connected after %s", names, limit)
}

// waitForStep sleeps until n time-step boundaries have passed.
func waitForStep(n int) {
	now := time.Now()
	next := now.Truncate(step).Add(time.Duration(n) * step)
	time.Sleep(time.Until(next) + 1500*time.Millisecond) // let both ends tick
}

func ping(t *testing.T, from string) error {
	t.Helper()
	out, err := run(t, from, "ping", "-c", "3", "-W", "2", serverTunnel)
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func endpointAddr(t *testing.T, ep string) netip.Addr {
	t.Helper()
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		t.Fatalf("bad endpoint %q: %v", ep, err)
	}
	return ap.Addr()
}

// ---- tests ----

func TestTenantsReachServerThroughTunnel(t *testing.T) {
	for _, c := range []string{"alice", "bob"} {
		if err := ping(t, c); err != nil {
			t.Errorf("%s cannot reach %s through the tunnel: %v", c, serverTunnel, err)
		}
	}
}

func TestEachTenantLocksItsOwnAddress(t *testing.T) {
	s := readServer(t)
	seen := map[netip.Addr]string{}
	for _, name := range []string{"alice", "bob"} {
		p := s.peer(t, name)
		if !p.Connected || len(p.Pinned) == 0 {
			t.Fatalf("%s: server reports connected=%v pinned=%v", name, p.Connected, p.Pinned)
		}
		ep := endpointAddr(t, readClient(t, name).Endpoint)
		if !slices.Contains(p.Pinned, ep) {
			t.Errorf("%s dials %s but the server pinned %v", name, ep, p.Pinned)
		}
		for _, a := range p.Pinned {
			if other, dup := seen[a]; dup {
				t.Errorf("address %s pinned for both %s and %s", a, other, name)
			}
			seen[a] = name
		}
	}
}

func TestLockedAddressSurvivesRotation(t *testing.T) {
	before := readClient(t, "alice")
	waitForStep(3) // well past the skew window
	after := readClient(t, "alice")

	if after.Endpoint != before.Endpoint {
		t.Fatalf("alice's endpoint moved during a live session: %s -> %s", before.Endpoint, after.Endpoint)
	}
	if after.Counter < before.Counter+3 {
		t.Fatalf("counter only advanced %d -> %d", before.Counter, after.Counter)
	}
	locked := endpointAddr(t, after.Endpoint)
	p := readServer(t).peer(t, "alice")
	if slices.Contains(p.Window, locked) {
		t.Fatalf("precondition: %s should have rotated out of alice's window %v", locked, p.Window)
	}
	if !slices.Contains(p.Pinned, locked) {
		t.Fatalf("server dropped the lock on %s (pinned %v)", locked, p.Pinned)
	}
	if err := ping(t, "alice"); err != nil {
		t.Fatalf("tunnel broke after rotation: %v", err)
	}
}

func TestIdleTenantKeepsRotating(t *testing.T) {
	first := readServer(t).peer(t, "carol")
	waitForStep(3)
	s := readServer(t)
	later := s.peer(t, "carol")

	if later.Connected {
		t.Fatal("carol has no client but shows as connected")
	}
	if later.Current == first.Current {
		t.Fatalf("carol's address did not rotate: %s", first.Current)
	}
	addrs, err := run(t, "server", "ip", "-6", "addr", "show", "dev", "eth0")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range later.Window {
		if !strings.Contains(addrs, a.String()+"/128") {
			t.Errorf("carol's current address %s not on the server uplink", a)
		}
	}
	for _, a := range first.Window {
		if slices.Contains(later.Window, a) {
			continue
		}
		if strings.Contains(addrs, a.String()+"/128") {
			t.Errorf("carol's expired address %s still on the server uplink", a)
		}
	}
}

func TestExposedAddressesMatchGate(t *testing.T) {
	s := readServer(t)
	if !s.Gate.Enabled {
		t.Fatal("gate is disabled")
	}
	set, err := run(t, "server", "nft", "list", "set", "inet", "vast", "endpoints")
	if err != nil {
		t.Fatalf("list gate set: %v\n%s", err, set)
	}
	addrs, _ := run(t, "server", "ip", "-6", "addr", "show", "dev", "eth0")
	for _, a := range s.Exposed {
		if !strings.Contains(set, a.String()) {
			t.Errorf("exposed address %s missing from the nftables gate", a)
		}
		if !strings.Contains(addrs, a.String()+"/128") {
			t.Errorf("exposed address %s missing from eth0", a)
		}
	}
	// 3 tenants without a lock contribute a 3-address window; locks add more.
	if len(s.Exposed) < 5*3 {
		t.Errorf("only %d addresses exposed for 5 tenants", len(s.Exposed))
	}
	if strings.Contains(set, serverStatic+",") || strings.Contains(set, serverStatic+" ") {
		t.Errorf("static address %s is in the gate", serverStatic)
	}
}

func TestWrongSecretCannotConnect(t *testing.T) {
	if c := readClient(t, "mallory"); c.Connected {
		t.Fatal("mallory (wrong secret) completed a handshake")
	}
	if p := readServer(t).peer(t, "mallory"); p.Connected {
		t.Fatal("server reports a session for mallory")
	}
	if err := ping(t, "mallory"); err == nil {
		t.Fatal("mallory reached the server through the tunnel")
	}
}

func TestStaticAddressIsGated(t *testing.T) {
	before := readServer(t).Gate.Drops
	if err := ping(t, "eve"); err == nil {
		t.Fatal("eve reached the server via its static address")
	}
	if c := readClient(t, "eve"); c.Connected {
		t.Fatal("eve completed a handshake against the static address")
	}
	if p := readServer(t).peer(t, "eve"); p.Connected {
		t.Fatal("server reports a session for eve")
	}
	time.Sleep(2 * time.Second)
	if after := readServer(t).Gate.Drops; after <= before {
		t.Fatalf("gate drop counter did not move (%d -> %d); eve's packets were not dropped by the gate", before, after)
	}
}

func TestClientRestartReconnects(t *testing.T) {
	if out, err := compose("restart", "-t", "1", "bob"); err != nil {
		t.Fatalf("restart bob: %v\n%s", err, out)
	}
	if err := waitConnected(45*time.Second, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := ping(t, "bob"); err != nil {
		t.Fatalf("bob cannot reach the server after restarting: %v", err)
	}
	ep := endpointAddr(t, readClient(t, "bob").Endpoint)
	if p := readServer(t).peer(t, "bob"); !slices.Contains(p.Pinned, ep) {
		t.Fatalf("bob reconnected on %s but the server pinned %v", ep, p.Pinned)
	}
}

func TestServerShutsDownGracefully(t *testing.T) {
	// Run last: SIGTERM the server and check it took the clean-up path.
	// (restart: unless-stopped does not restart an explicit stop.)
	if out, err := compose("stop", "-t", "5", "server"); err != nil {
		t.Fatalf("stop server: %v\n%s", err, out)
	}
	out, _ := compose("logs", "--no-color", "server")
	if !bytes.Contains(out, []byte("shutting down")) {
		t.Fatalf("server did not shut down cleanly:\n%s", out)
	}
}
