package netctl

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type call struct {
	stdin string
	argv  string
}

type fakeRunner struct {
	calls []call
	out   map[string]string // argv prefix -> output
	fail  map[string]string // argv prefix -> output returned with an error
}

func (f *fakeRunner) Run(stdin, name string, args ...string) ([]byte, error) {
	argv := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, call{stdin, argv})
	for p, o := range f.fail {
		if strings.HasPrefix(argv, p) {
			return []byte(o), errors.New("exit status 2")
		}
	}
	for p, o := range f.out {
		if strings.HasPrefix(argv, p) {
			return []byte(o), nil
		}
	}
	return nil, nil
}

func underlay(r Runner) *Underlay {
	return &Underlay{R: r, Iface: "eth0", Port: 51820, Firewall: true, SeenTimeout: 180 * time.Second}
}

func TestAddressCommands(t *testing.T) {
	r := &fakeRunner{}
	u := underlay(r)
	a := netip.MustParseAddr("fd00:7a57::1:2:3:4")
	u.AddAddress(a)
	u.DelAddress(a)
	want := []string{
		"ip -6 addr add fd00:7a57::1:2:3:4/128 dev eth0 nodad",
		"ip -6 addr del fd00:7a57::1:2:3:4/128 dev eth0",
	}
	for i, w := range want {
		if r.calls[i].argv != w {
			t.Fatalf("call %d: %q want %q", i, r.calls[i].argv, w)
		}
	}
}

func TestAddressCommandsAreIdempotent(t *testing.T) {
	r := &fakeRunner{fail: map[string]string{
		"ip -6 addr add": "RTNETLINK answers: File exists",
		"ip -6 addr del": "RTNETLINK answers: Cannot assign requested address",
	}}
	u := underlay(r)
	a := netip.MustParseAddr("fd00::1")
	if err := u.AddAddress(a); err != nil {
		t.Fatalf("add of existing address should succeed: %v", err)
	}
	if err := u.DelAddress(a); err != nil {
		t.Fatalf("delete of missing address should succeed: %v", err)
	}
	r.fail = map[string]string{"ip -6 addr add": "RTNETLINK answers: Operation not permitted"}
	if err := u.AddAddress(a); err == nil {
		t.Fatal("other failures must be reported")
	}
}

func TestRulesetShape(t *testing.T) {
	rs := underlay(&fakeRunner{}).Ruleset()
	for _, want := range []string{
		"delete table inet vast",
		"meta nfproto ipv4 udp dport 51820 counter name \"gate_drops\" drop",
		"udp dport 51820 ip6 daddr != @endpoints counter name \"gate_drops\" drop",
		"udp dport 51820 update @seen { ip6 daddr . ip6 saddr }",
		"timeout 180s",
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset missing %q", want)
		}
	}
	// The flow log must come after the drop, so it only records traffic
	// that was let through.
	if strings.Index(rs, "update @seen") < strings.Index(rs, "!= @endpoints") {
		t.Error("flow log rule precedes the gate")
	}
}

func TestSetGateIsOneTransaction(t *testing.T) {
	r := &fakeRunner{}
	u := underlay(r)
	u.SetGate([]netip.Addr{netip.MustParseAddr("fd00::a"), netip.MustParseAddr("fd00::b")})
	if len(r.calls) != 1 || r.calls[0].argv != "nft -f -" {
		t.Fatalf("expected a single nft -f - call, got %+v", r.calls)
	}
	want := "flush set inet vast endpoints\nadd element inet vast endpoints { fd00::a, fd00::b }\n"
	if r.calls[0].stdin != want {
		t.Fatalf("stdin %q want %q", r.calls[0].stdin, want)
	}

	r.calls = nil
	u.SetGate(nil)
	if r.calls[0].stdin != "flush set inet vast endpoints\n" {
		t.Fatalf("empty gate should only flush, got %q", r.calls[0].stdin)
	}
}

func TestFirewallOff(t *testing.T) {
	r := &fakeRunner{}
	u := underlay(r)
	u.Firewall = false
	u.InstallGate()
	u.SetGate([]netip.Addr{netip.MustParseAddr("fd00::a")})
	flows, err := u.Flows()
	if len(r.calls) != 0 || flows != nil || err != nil {
		t.Fatalf("firewall off should be a no-op, got calls %+v flows %v err %v", r.calls, flows, err)
	}
}

func TestParseFlows(t *testing.T) {
	// Captured from nft 1.1.3 (Alpine 3.22) inside the server container,
	// plus one bare element as older nft versions print them.
	out := `{"nftables": [{"metainfo": {"version": "1.1.3", "release_name": "Commodore Bullmoose #4", "json_schema_version": 1}},
	{"set": {"family": "inet", "name": "seen", "table": "vast", "type": ["ipv6_addr", "ipv6_addr"], "handle": 4,
	"size": 65535, "flags": ["timeout", "dynamic"], "timeout": 180,
	"elem": [{"elem": {"val": {"concat": ["fd00:7a57::50a3:fb67:729e:9248", "fd00:7a57::20"]}, "timeout": 180, "expires": 179}},
	         {"concat": ["fd00:7a57::628:d77b:f381:dae7", "fd00:7a57::21"]}]}}]}`
	flows, err := ParseFlows([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 2 {
		t.Fatalf("got %d flows, want 2: %+v", len(flows), flows)
	}
	if flows[0].Dst.String() != "fd00:7a57::50a3:fb67:729e:9248" || flows[0].Src.String() != "fd00:7a57::20" {
		t.Fatalf("flow 0 = %+v", flows[0])
	}
	if flows[1].Src.String() != "fd00:7a57::21" {
		t.Fatalf("flow 1 = %+v", flows[1])
	}

	empty := `{"nftables": [{"metainfo": {}}, {"set": {"name": "seen"}}]}`
	flows, err = ParseFlows([]byte(empty))
	if err != nil || flows == nil || len(flows) != 0 {
		t.Fatalf("empty set should give an empty non-nil slice, got %v %v", flows, err)
	}
}

func TestDrops(t *testing.T) {
	r := &fakeRunner{out: map[string]string{
		"nft -j list counter": `{"nftables": [{"metainfo": {}}, {"counter": {"family": "inet", "name": "gate_drops", "table": "vast", "packets": 42, "bytes": 6048}}]}`,
	}}
	n, err := underlay(r).Drops()
	if err != nil || n != 42 {
		t.Fatalf("drops = %d, %v; want 42", n, err)
	}
}
