// Package wgdev creates a WireGuard interface, either in the kernel or with
// the embedded userspace implementation (wireguard-go), and configures it
// through wgctrl, which works the same way against either.
package wgdev

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"vast/internal/netctl"
)

// Device is an open WireGuard interface.
type Device struct {
	Name string
	Mode string // "kernel" or "userspace"

	log  *slog.Logger
	link netctl.Link
	wg   *wgctrl.Client
	dev  *device.Device
	uapi net.Listener
}

// Open creates the interface. mode is "kernel", "userspace" or "auto"
// (kernel first, userspace if the kernel module is unavailable).
func Open(name, mode string, mtu int, r netctl.Runner, log *slog.Logger) (*Device, error) {
	d := &Device{Name: name, log: log, link: netctl.Link{R: r, Name: name}}
	// A previous run that was killed may have left the link behind.
	_ = d.link.Delete()

	var err error
	switch mode {
	case "kernel":
		err = d.openKernel()
	case "userspace":
		err = d.openUserspace(mtu)
	case "auto":
		if kerr := d.openKernel(); kerr != nil {
			log.Info("kernel WireGuard unavailable, using embedded wireguard-go", "reason", kerr)
			err = d.openUserspace(mtu)
		}
	default:
		err = fmt.Errorf("unknown mode %q", mode)
	}
	if err != nil {
		return nil, err
	}
	if err := d.link.Up(mtu); err != nil {
		d.Close()
		return nil, err
	}
	d.wg, err = wgctrl.New()
	if err != nil {
		d.Close()
		return nil, err
	}
	log.Info("WireGuard interface ready", "interface", name, "mode", d.Mode)
	return d, nil
}

func (d *Device) openKernel() error {
	if err := d.link.CreateWireGuard(); err != nil {
		return err
	}
	d.Mode = "kernel"
	return nil
}

func (d *Device) openUserspace(mtu int) error {
	t, err := tun.CreateTUN(d.Name, mtu)
	if err != nil {
		return fmt.Errorf("create tun (is /dev/net/tun available?): %w", err)
	}
	if real, err := t.Name(); err == nil {
		d.Name = real
	}
	level := device.LogLevelError
	d.dev = device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(level, "wireguard-go: "))

	f, err := ipc.UAPIOpen(d.Name)
	if err != nil {
		d.dev.Close()
		return fmt.Errorf("open UAPI socket: %w", err)
	}
	d.uapi, err = ipc.UAPIListen(d.Name, f)
	if err != nil {
		d.dev.Close()
		return fmt.Errorf("listen on UAPI socket: %w", err)
	}
	go func() {
		for {
			c, err := d.uapi.Accept()
			if err != nil {
				return
			}
			go d.dev.IpcHandle(c)
		}
	}()
	if err := d.dev.Up(); err != nil {
		return err
	}
	d.Mode = "userspace"
	return nil
}

// AddAddress assigns the tunnel address.
func (d *Device) AddAddress(p netip.Prefix) error { return d.link.AddPrefix(p) }

// Configure applies a full device configuration.
func (d *Device) Configure(cfg wgtypes.Config) error { return d.wg.ConfigureDevice(d.Name, cfg) }

// Peers returns the device's peers.
func (d *Device) Peers() ([]wgtypes.Peer, error) {
	dev, err := d.wg.Device(d.Name)
	if err != nil {
		return nil, err
	}
	return dev.Peers, nil
}

// Close tears the interface down.
func (d *Device) Close() error {
	var errs []error
	if d.wg != nil {
		errs = append(errs, d.wg.Close())
	}
	if d.uapi != nil {
		errs = append(errs, d.uapi.Close())
	}
	if d.dev != nil {
		d.dev.Close() // also removes the tun
	} else {
		errs = append(errs, d.link.Delete())
	}
	return errors.Join(errs...)
}

// PeerTunnel adapts one peer of a Device to client.Tunnel.
type PeerTunnel struct {
	Dev       *Device
	Key       wgtypes.Key
	Keepalive time.Duration
}

// SetEndpoint points the peer at a new endpoint. Re-sending the keepalive
// interval makes WireGuard send a packet straight away, which starts a
// handshake without waiting for traffic.
func (p *PeerTunnel) SetEndpoint(ep netip.AddrPort) error {
	ka := p.Keepalive
	return p.Dev.Configure(wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey:                   p.Key,
		UpdateOnly:                  true,
		Endpoint:                    net.UDPAddrFromAddrPort(ep),
		PersistentKeepaliveInterval: &ka,
	}}})
}

// LastHandshake returns the peer's most recent handshake time.
func (p *PeerTunnel) LastHandshake() (time.Time, error) {
	peers, err := p.Dev.Peers()
	if err != nil {
		return time.Time{}, err
	}
	for _, pr := range peers {
		if pr.PublicKey == p.Key {
			return pr.LastHandshakeTime, nil
		}
	}
	return time.Time{}, fmt.Errorf("peer %s not configured", p.Key)
}
