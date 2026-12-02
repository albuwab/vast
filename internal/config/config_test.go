package config

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func generate(t *testing.T, peers ...string) (*Server, map[string]*Client) {
	t.Helper()
	srv, clients, err := Generate(GenerateOptions{
		Peers:          peers,
		EndpointPrefix: netip.MustParsePrefix("fd00:7a57::/64"),
		TunnelPrefix:   netip.MustParsePrefix("fd00:5a57:1::/64"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, clients
}

func TestGenerateRoundTrip(t *testing.T) {
	srv, clients := generate(t, "alice", "bob")
	dir := t.TempDir()
	if err := WriteJSON(filepath.Join(dir, "server.json"), srv); err != nil {
		t.Fatal(err)
	}
	for name, c := range clients {
		if err := WriteJSON(filepath.Join(dir, name+".json"), c); err != nil {
			t.Fatal(err)
		}
	}

	s, err := LoadServer(filepath.Join(dir, "server.json"))
	if err != nil {
		t.Fatalf("load server: %v", err)
	}
	if s.ListenPort != 51820 || s.Skew != 1 || s.TimeStep.Duration != 30*time.Second || !s.FirewallEnabled() {
		t.Fatalf("defaults not applied: %+v", s)
	}
	if got := s.TunnelAddress.String(); got != "fd00:5a57:1::1/64" {
		t.Fatalf("server tunnel address %s", got)
	}

	for i, p := range s.Peers {
		c, err := LoadClient(filepath.Join(dir, p.Name+".json"))
		if err != nil {
			t.Fatalf("load client %s: %v", p.Name, err)
		}
		if !bytes.Equal(c.Secret, p.Secret) {
			t.Fatalf("%s: client and server secrets differ", p.Name)
		}
		if c.PrivateKey.PublicKey() != p.PublicKey.Key {
			t.Fatalf("%s: client key does not match the server's peer entry", p.Name)
		}
		if c.ServerPublicKey.Key != s.PrivateKey.PublicKey() {
			t.Fatalf("%s: wrong server public key", p.Name)
		}
		if c.EndpointPrefix != s.EndpointPrefix {
			t.Fatalf("%s: endpoint prefixes differ", p.Name)
		}
		wantIP := netip.MustParsePrefix("fd00:5a57:1::/64").Addr()
		for j := 0; j < i+2; j++ {
			wantIP = wantIP.Next()
		}
		if p.AllowedIPs[0] != netip.PrefixFrom(wantIP, 128) {
			t.Fatalf("%s: allowed ip %s, want %s/128", p.Name, p.AllowedIPs[0], wantIP)
		}
	}

	st, _ := os.Stat(filepath.Join(dir, "server.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("config written with mode %v, want 0600", st.Mode().Perm())
	}
}

func TestSecretsAreUnique(t *testing.T) {
	srv, _ := generate(t, "a", "b", "c")
	for i := range srv.Peers {
		for j := i + 1; j < len(srv.Peers); j++ {
			if bytes.Equal(srv.Peers[i].Secret, srv.Peers[j].Secret) {
				t.Fatal("two peers got the same secret")
			}
		}
	}
}

func TestServerValidation(t *testing.T) {
	cases := map[string]func(s *Server){
		"duplicate name":   func(s *Server) { s.Peers[1].Name = s.Peers[0].Name },
		"duplicate key":    func(s *Server) { s.Peers[1].PublicKey = s.Peers[0].PublicKey },
		"short secret":     func(s *Server) { s.Peers[0].Secret = []byte("abc") },
		"no allowed ips":   func(s *Server) { s.Peers[0].AllowedIPs = nil },
		"ipv4 prefix":      func(s *Server) { s.EndpointPrefix = netip.MustParsePrefix("10.0.0.0/8") },
		"bad mode":         func(s *Server) { s.Mode = "magic" },
		"no peers":         func(s *Server) { s.Peers = nil },
		"skew too large":   func(s *Server) { s.Skew = 9 },
		"timeout <= tick":  func(s *Server) { s.SessionTimeout.Duration = time.Second },
		"missing tunnel":   func(s *Server) { s.TunnelAddress = netip.Prefix{} },
		"zero private key": func(s *Server) { s.PrivateKey = Key{} },
	}
	for name, mutate := range cases {
		srv, _ := generate(t, "a", "b")
		srv.Common.defaults("x")
		srv.Rotation.defaults()
		srv.Skew = 1
		mutate(srv)
		if err := srv.Validate(); err == nil {
			t.Errorf("%s: expected a validation error", name)
		}
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, []byte(`{"interfase": "wg0"}`), 0o600)
	_, err := LoadClient(path)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("expected unknown field error, got %v", err)
	}
}

func TestEndpointOverrideMustBeAnAddress(t *testing.T) {
	_, clients := generate(t, "a")
	c := clients["a"]
	c.Common.defaults("x")
	c.Rotation.defaults()
	c.EndpointOverride = "not-an-ip"
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for bad endpoint_override")
	}
}
