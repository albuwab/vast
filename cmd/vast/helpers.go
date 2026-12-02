package main

import (
	"log/slog"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"vast/internal/client"
	"vast/internal/config"
	"vast/internal/netctl"
	"vast/internal/wgdev"
)

func wgdevOpen(c config.Common, r netctl.Runner, log *slog.Logger) (*wgdev.Device, error) {
	return wgdev.Open(c.Interface, c.Mode, c.MTU, r, log)
}

type wgdevPeer struct {
	dev       *wgdev.Device
	key       wgtypes.Key
	keepalive time.Duration
}

func (p *wgdevPeer) adapter() client.Tunnel {
	return &wgdev.PeerTunnel{Dev: p.dev, Key: p.key, Keepalive: p.keepalive}
}

func ipNets(ps []netip.Prefix) []net.IPNet {
	out := make([]net.IPNet, 0, len(ps))
	for _, p := range ps {
		out = append(out, net.IPNet{
			IP:   p.Addr().AsSlice(),
			Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
		})
	}
	return out
}
