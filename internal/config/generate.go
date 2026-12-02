package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// GenerateOptions describes a deployment to generate keys and configs for.
type GenerateOptions struct {
	Peers          []string
	EndpointPrefix netip.Prefix // underlay /64 the server's endpoints are drawn from
	TunnelPrefix   netip.Prefix // inner network; the server takes the first host address
	TimeStep       time.Duration
	ListenPort     int
	Underlay       string
}

// Generate makes a server config plus one client config per peer, with
// fresh WireGuard keys and 32-byte TOTP secrets.
func Generate(o GenerateOptions) (*Server, map[string]*Client, error) {
	if len(o.Peers) == 0 {
		return nil, nil, errors.New("no peers named")
	}
	if !o.TunnelPrefix.Addr().Is6() || o.TunnelPrefix.Bits() > 120 {
		return nil, nil, errors.New("tunnel prefix must be IPv6 and at most /120")
	}
	if o.TimeStep == 0 {
		o.TimeStep = 30 * time.Second
	}
	if o.ListenPort == 0 {
		o.ListenPort = 51820
	}
	if o.Underlay == "" {
		o.Underlay = "eth0"
	}
	tun := o.TunnelPrefix.Masked()
	host := tun.Addr().Next()

	serverKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, nil, err
	}
	rot := Rotation{EndpointPrefix: o.EndpointPrefix.Masked(), TimeStep: Duration{o.TimeStep}}
	srv := &Server{
		Common: Common{
			PrivateKey:    Key{serverKey},
			TunnelAddress: netip.PrefixFrom(host, tun.Bits()),
		},
		Rotation:          rot,
		ListenPort:        o.ListenPort,
		UnderlayInterface: o.Underlay,
	}
	clients := map[string]*Client{}
	for _, name := range o.Peers {
		if _, dup := clients[name]; dup {
			return nil, nil, fmt.Errorf("peer %q named twice", name)
		}
		host = host.Next()
		if !tun.Contains(host) {
			return nil, nil, errors.New("tunnel prefix too small for this many peers")
		}
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, nil, err
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, nil, err
		}
		srv.Peers = append(srv.Peers, ServerPeer{
			Name:       name,
			PublicKey:  Key{key.PublicKey()},
			Secret:     secret,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(host, 128)},
		})
		clients[name] = &Client{
			Common: Common{
				PrivateKey:    Key{key},
				TunnelAddress: netip.PrefixFrom(host, tun.Bits()),
			},
			Rotation:        rot,
			ServerPublicKey: Key{serverKey.PublicKey()},
			ServerPort:      o.ListenPort,
			Secret:          secret,
			AllowedIPs:      []netip.Prefix{tun},
		}
	}
	return srv, clients, nil
}
