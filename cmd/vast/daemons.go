package main

import (
	"flag"
	"fmt"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"vast/internal/client"
	"vast/internal/config"
	"vast/internal/netctl"
	"vast/internal/server"
	"vast/internal/state"
	"vast/internal/totp"
)

// serverState is what the server writes to its state file.
type serverState struct {
	server.Snapshot
	Interface string `json:"interface"`
	Mode      string `json:"mode"`
	Gate      struct {
		Enabled bool   `json:"enabled"`
		Drops   uint64 `json:"drops"`
	} `json:"gate"`
}

func cmdServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	path := fs.String("config", "/etc/vast/server.json", "config file")
	debug := fs.Bool("debug", false, "debug logging")
	fs.Parse(args)

	cfg, err := config.LoadServer(*path)
	if err != nil {
		return err
	}
	log := newLogger(*debug)
	r := netctl.Exec{}

	dev, err := wgdevOpen(cfg.Common, r, log)
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.AddAddress(cfg.TunnelAddress); err != nil {
		return err
	}

	wgPeers := make([]wgtypes.PeerConfig, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		wgPeers = append(wgPeers, wgtypes.PeerConfig{
			PublicKey:         p.PublicKey.Key,
			ReplaceAllowedIPs: true,
			AllowedIPs:        ipNets(p.AllowedIPs),
		})
	}
	port := cfg.ListenPort
	if err := dev.Configure(wgtypes.Config{
		PrivateKey:   &cfg.PrivateKey.Key,
		ListenPort:   &port,
		ReplacePeers: true,
		Peers:        wgPeers,
	}); err != nil {
		return fmt.Errorf("configure WireGuard: %w", err)
	}

	under := &netctl.Underlay{
		R:           r,
		Iface:       cfg.UnderlayInterface,
		Port:        cfg.ListenPort,
		Firewall:    cfg.FirewallEnabled(),
		SeenTimeout: cfg.SessionTimeout.Duration,
	}
	if err := under.InstallGate(); err != nil {
		return fmt.Errorf("install nftables gate: %w", err)
	}
	defer under.RemoveGate()
	if !under.Firewall {
		log.Warn("firewall gate disabled: the static address still accepts WireGuard traffic")
	}

	mgr, err := server.New(cfg.Rotation, cfg.Peers, under, server.Options{
		Skew:           cfg.Skew,
		SessionTimeout: cfg.SessionTimeout.Duration,
		Logger:         log,
	})
	if err != nil {
		return err
	}
	defer mgr.Cleanup()

	log.Info("vast server running",
		"underlay", cfg.UnderlayInterface, "prefix", cfg.EndpointPrefix,
		"step", cfg.TimeStep.Duration, "tenants", len(cfg.Peers), "port", cfg.ListenPort)

	ctx, stop := signalContext()
	defer stop()
	tick := time.NewTicker(cfg.Tick.Duration)
	defer tick.Stop()
	for {
		now := time.Now()
		peers, err := dev.Peers()
		if err != nil {
			log.Error("read WireGuard peers", "err", err)
		}
		status := map[wgtypes.Key]server.PeerStatus{}
		for _, p := range peers {
			st := server.PeerStatus{LastHandshake: p.LastHandshakeTime}
			if p.Endpoint != nil {
				st.Endpoint = p.Endpoint.AddrPort()
			}
			status[p.PublicKey] = st
		}
		flows, err := under.Flows()
		if err != nil {
			log.Error("read gate flow log", "err", err)
			flows = nil
		}
		if err := mgr.Tick(now, status, flows); err != nil {
			log.Error("reconcile", "err", err)
		}

		st := serverState{Snapshot: mgr.Snapshot(), Interface: dev.Name, Mode: dev.Mode}
		st.Gate.Enabled = under.Firewall
		if st.Gate.Drops, err = under.Drops(); err != nil {
			log.Debug("read gate counter", "err", err)
		}
		if err := state.Write(cfg.StateFile, st); err != nil {
			log.Error("write state", "err", err)
		}

		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return nil
		case <-tick.C:
		}
	}
}

// clientState is what the client writes to its state file.
type clientState struct {
	client.Snapshot
	Interface string `json:"interface"`
	Mode      string `json:"mode"`
}

func cmdClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	path := fs.String("config", "/etc/vast/client.json", "config file")
	debug := fs.Bool("debug", false, "debug logging")
	fs.Parse(args)

	cfg, err := config.LoadClient(*path)
	if err != nil {
		return err
	}
	log := newLogger(*debug)
	r := netctl.Exec{}

	d, err := totp.New(cfg.EndpointPrefix, cfg.Secret, cfg.TimeStep.Duration)
	if err != nil {
		return err
	}
	dev, err := wgdevOpen(cfg.Common, r, log)
	if err != nil {
		return err
	}
	defer dev.Close()
	if err := dev.AddAddress(cfg.TunnelAddress); err != nil {
		return err
	}
	ka := cfg.Keepalive.Duration
	if err := dev.Configure(wgtypes.Config{
		PrivateKey:   &cfg.PrivateKey.Key,
		ReplacePeers: true,
		Peers: []wgtypes.PeerConfig{{
			PublicKey:                   cfg.ServerPublicKey.Key,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  ipNets(cfg.AllowedIPs),
			PersistentKeepaliveInterval: &ka,
		}},
	}); err != nil {
		return fmt.Errorf("configure WireGuard: %w", err)
	}

	var override netip.Addr
	if cfg.EndpointOverride != "" {
		override = netip.MustParseAddr(cfg.EndpointOverride)
		log.Warn("endpoint_override set: rotation disabled", "endpoint", override)
	}
	tun := &wgdevPeer{dev: dev, key: cfg.ServerPublicKey.Key, keepalive: ka}
	ctl := client.New(d, uint16(cfg.ServerPort), cfg.SessionTimeout.Duration, tun.adapter(), override, log)

	log.Info("vast client running", "prefix", cfg.EndpointPrefix, "step", cfg.TimeStep.Duration)

	ctx, stop := signalContext()
	defer stop()
	tick := time.NewTicker(cfg.Tick.Duration)
	defer tick.Stop()
	for {
		if err := ctl.Tick(time.Now()); err != nil {
			log.Error("tick", "err", err)
		}
		st := clientState{Snapshot: ctl.Snapshot(), Interface: dev.Name, Mode: dev.Mode}
		if err := state.Write(cfg.StateFile, st); err != nil {
			log.Error("write state", "err", err)
		}
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return nil
		case <-tick.C:
		}
	}
}
